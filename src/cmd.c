// The command line (the Rust's cmd/mod.rs and cmd/version.rs, the Go's app/romaine-auth): every
// command, its flags, usage errors and output. A failure is printed as `romaine-auth: <it>`, exit 1.
#include <buildinfo.h>
#include <platform.h>

#include "auth_internal.h"

#define USAGE                                                                                                          \
    "use enroll NAME, pc-cert, user-login, whoami [--human], token --out FILE [--audience openproject], home-token "  \
    "--role ROLE --out FILE, bao get|list|post|patch|delete PATH, ssh [-t] --user USER HOST [COMMAND...], azure "     \
    "request --reason TEXT [--session ID] [--minutes N] [--no-wait] | azure wait ID [--json] | azure login, "         \
    "break-glass request --reason TEXT --session ID --scope TEXT [--minutes N] [--no-wait] | break-glass wait ID "    \
    "[--json] | break-glass status --session ID [--json] [--azure] [--all], give --kind break-glass --session ID "    \
    "--minutes N, approve|deny --kind break-glass|azure-access|agent-device ID, agent-device "                        \
    "key|request|wait|registration|adopt, cluster token [--session ID], tailnet join [--force], git-credential "      \
    "get|store|erase|register, serve --config FILE, trust --write FILE, or version"

void auth_op_path(str arg, struct buf *out) {
    bool drive = arg.len >= 3 &&
                 ((arg.ptr[0] >= 'A' && arg.ptr[0] <= 'Z') || (arg.ptr[0] >= 'a' && arg.ptr[0] <= 'z')) &&
                 arg.ptr[1] == ':' && arg.ptr[2] == '/';
    if (!drive) {
        buf_put(out, arg);
        return;
    }
    str rest = str_slice(arg, 3, arg.len - 3);
    // `.` stops at a line break; the lazy match takes the first /api/v3/ before one.
    str line = str_slice(rest, 0, str_find(rest, STR("\n")));
    size_t at = str_find(line, STR("/api/v3/"));
    if (at == line.len) {
        buf_put(out, arg);
        return;
    }
    buf_put(out, STR("/api/v3/"));
    size_t after = at + STR("/api/v3/").len;
    buf_put(out, str_slice(rest, after, rest.len - after));
}

static void cmd_version(void) {
    str version = buildinfo_tag();
    if (version.len == 0) {
        auth_println(STR("romaine-auth: development build, not from CI"));
        return;
    }
    auth_printlnf("romaine-auth %.*s", (int)version.len, version.ptr);
    str repo = buildinfo_repo();
    str server = buildinfo_server();
    if (repo.len > 0 && server.len > 0) {
        while (server.len > 0 && server.ptr[server.len - 1] == '/') {
            server.len--;
        }
        auth_printlnf("from %.*s/%.*s", (int)server.len, server.ptr, (int)repo.len, repo.ptr);
    }
    str built = buildinfo_built();
    if (built.len > 0) {
        auth_printlnf("built %.*s", (int)built.len, built.ptr);
    }
}

// Go's requestBody: an API call's body from the file named, or stdin for --body-stdin, so a secret
// never goes on the command line. None is an empty body.
STATUS static enum status cmd_request_body(const str *args, size_t count, struct buf *out, struct error *err) {
    if (count == 0) {
        return status_ok;
    }
    if (str_eq(args[0], STR("--body-stdin"))) {
        size_t limit = (size_t)10 << 20;
        char chunk[16384];
        while (out->len < limit) {
            size_t want = limit - out->len < sizeof chunk ? limit - out->len : sizeof chunk;
            size_t got = 0;
            if (platform_tty_read_stdin(chunk, want, &got, err) != status_ok) {
                return status_failed;
            }
            if (got == 0) {
                break;
            }
            buf_put(out, (str){chunk, got});
        }
        return status_ok;
    }
    return platform_file_read(args[0], out, err);
}

STATUS static enum status cmd_grant(const str *args, size_t count, struct error *err) {
    if (count != 3) {
        error_set(err, "grant MACHINE-SUBJECT APPS-JSON-FILE");
        return status_failed;
    }
    struct buf data;
    buf_init(&data, alloc_heap());
    enum status st = platform_file_read(args[2], &data, err);
    if (st == status_ok) {
        st = auth_set_machine_grants(args[1], buf_str(&data), err);
    }
    buf_drop(&data);
    return st;
}

STATUS static enum status cmd_enroll(const str *args, size_t count, struct error *err) {
    if (count != 2) {
        error_set(err, "enroll needs the machine's name");
        return status_failed;
    }
    struct authclient_registration reg;
    authclient_registration_init(&reg);
    enum status st = auth_enroll(args[1], &reg, err);
    if (st == status_ok) {
        auth_printlnf("Enrolled machine %.*s (%.*s).", (int)reg.name.len, reg.name.ptr, (int)reg.subject.len,
                      reg.subject.ptr);
        // git signs in to source with this machine's tokens (git_credential.c).
        st = auth_git_credential_register(err);
    }
    authclient_registration_drop(&reg);
    return st;
}

STATUS static enum status cmd_pc_cert(size_t count, struct error *err) {
    if (count != 1) {
        error_set(err, "pc-cert takes no arguments");
        return status_failed;
    }
    bool installed = false;
    struct authclient_error e;
    if (authclient_pc_cert_install(&installed, &e) != status_ok) {
        return auth_from_client(&e, err);
    }
    auth_println(installed ? STR("installed") : STR("current"));
    return status_ok;
}

STATUS static enum status cmd_whoami(const str *args, size_t count, struct error *err) {
    bool human = count == 2 && str_eq(args[1], STR("--human"));
    if (!human && count != 1) {
        error_set(err, "whoami accepts only --human");
        return status_failed;
    }
    struct buf dir;
    struct buf token;
    buf_init(&dir, alloc_heap());
    buf_init(&token, alloc_heap());
    authclient_config_dir(&dir);
    struct authclient_error e;
    enum status st = human ? authclient_read_human_token(buf_str(&dir), &token, &e)
                           : authclient_read_machine_token(buf_str(&dir), &token, &e);
    buf_drop(&dir);
    if (st != status_ok) {
        buf_drop(&token);
        return auth_from_client(&e, err);
    }
    struct authclient_claims c;
    st = authclient_parse_claims(buf_str(&token), &c, err);
    buf_drop(&token);
    if (st != status_ok) {
        return status_failed;
    }
    struct buf out;
    buf_init(&out, alloc_heap());
    struct auth_json j;
    auth_json_begin(&j, &out);
    auth_json_str(&j, "email", buf_str(&c.email));
    auth_json_str(&j, "name", buf_str(&c.name));
    auth_json_str(&j, "purpose", buf_str(&c.purpose));
    auth_json_str(&j, "role", buf_str(&c.role));
    auth_json_str(&j, "subject", buf_str(&c.sub));
    auth_json_end(&j);
    auth_println(buf_str(&out));
    buf_drop(&out);
    authclient_claims_drop(&c);
    return status_ok;
}

// Saves a sign-in's credentials to path, readable by this user alone.
STATUS static enum status cmd_save(str path, const struct authclient_credentials *c, struct error *err) {
    struct authclient_error e;
    if (authclient_save_credentials(path, c, &e) != status_ok) {
        return auth_from_client(&e, err);
    }
    return status_ok;
}

struct token_flags {
    str out;
    str audience;
};

static const struct decl_arg token_args[] = {
    AUTH_FLAG_STR("out", "protected output file (required)", struct token_flags, out),
    AUTH_FLAG_STR("audience", "machine token audience", struct token_flags, audience),
};
static const struct decl_command token_command = AUTH_COMMAND("token", token_args);

STATUS static enum status cmd_token(const str *args, size_t count, struct error *err) {
    struct token_flags f = {0};
    size_t rest = 0;
    if (auth_flags(&token_command, args, count, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    if (f.out.len == 0 || rest != count) {
        error_set(err, "token requires --out FILE; credentials are never printed");
        return status_failed;
    }
    // OpenProject answers at home only: its token comes from the machine's own client in OpenBao,
    // as `op` gets it, never from auth.romaine.life's exchange (OPADMIN-23).
    struct authclient_credentials result;
    struct authclient_error e;
    enum status st;
    if (str_eq(f.audience, STR("openproject"))) {
        st = authclient_read_openproject_credentials(auth_cancel(), &result, &e);
    } else {
        struct authclient_fields fields = {0};
        if (f.audience.len > 0) {
            authclient_fields_set(&fields, STR("audience"), f.audience);
        }
        st = authclient_exchange(auth_cancel(), &fields, &result, &e);
        authclient_fields_drop(&fields);
    }
    if (st != status_ok) {
        return auth_from_client(&e, err);
    }
    if (result.token.len == 0) {
        error_set(err, "exchange returned no token");
        st = status_failed;
    } else {
        st = cmd_save(f.out, &result, err);
    }
    authclient_credentials_drop(&result);
    return st;
}

struct tailnet_flags {
    bool force;
};

static const struct decl_arg tailnet_args[] = {
    AUTH_FLAG_BOOL("force", "sign in again even when the node is running", struct tailnet_flags, force),
};
static const struct decl_command tailnet_command = AUTH_COMMAND("tailnet", tailnet_args);

STATUS static enum status cmd_tailnet(const struct auth_settings *settings, const str *args, size_t count,
                                      struct error *err) {
    if (count < 2 || !str_eq(args[1], STR("join"))) {
        error_set(err, "tailnet join [--force]");
        return status_failed;
    }
    struct tailnet_flags f = {0};
    size_t rest = 0;
    if (auth_flags(&tailnet_command, &args[2], count - 2, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    struct buf message;
    buf_init(&message, alloc_heap());
    enum status st = auth_join_tailnet(settings->tailnet_tag, f.force, &message, err);
    if (st == status_ok) {
        auth_println(buf_str(&message));
    }
    buf_drop(&message);
    return st;
}

struct home_token_flags {
    str out;
    str role;
};

static const struct decl_arg home_token_args[] = {
    AUTH_FLAG_STR("out", "protected output file (required)", struct home_token_flags, out),
    AUTH_FLAG_STR("role", "the home service's OpenBao token role (required)", struct home_token_flags, role),
};
static const struct decl_command home_token_command = AUTH_COMMAND("home-token", home_token_args);

STATUS static enum status cmd_home_token(const str *args, size_t count, struct error *err) {
    struct home_token_flags f = {0};
    size_t rest = 0;
    if (auth_flags(&home_token_command, args, count, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    if (f.out.len == 0 || f.role.len == 0 || rest != count) {
        error_set(err, "home-token requires --role ROLE and --out FILE; credentials are never printed");
        return status_failed;
    }
    struct authclient_credentials result;
    struct authclient_error e;
    if (authclient_home_token(auth_cancel(), f.role, &result, &e) != status_ok) {
        return auth_from_client(&e, err);
    }
    enum status st = cmd_save(f.out, &result, err);
    authclient_credentials_drop(&result);
    return st;
}

// An API call's answer on stdout as it came, whether or not the call then failed.
STATUS static enum status cmd_answer(enum status st, const struct buf *out, const struct authclient_error *e,
                              struct error *err) {
    struct error ignored;
    if (out->len > 0) {
        (void)platform_stdout_write(buf_str(out), &ignored);
    }
    return st == status_ok ? status_ok : auth_from_client(e, err);
}

STATUS static enum status cmd_op(const str *args, size_t count, struct error *err) {
    if (count < 3 ||
        (!str_eq(args[1], STR("get")) && !str_eq(args[1], STR("post")) && !str_eq(args[1], STR("patch")))) {
        error_set(err, "op get|post|patch /api/v3/PATH [BODY-FILE]");
        return status_failed;
    }
    struct buf path;
    buf_init(&path, alloc_heap());
    auth_op_path(args[2], &path);
    if (!str_starts_with(buf_str(&path), STR("/api/v3/"))) {
        buf_drop(&path);
        error_set(err, "an OpenProject API path is required");
        return status_failed;
    }
    struct buf body;
    buf_init(&body, alloc_heap());
    enum status st = cmd_request_body(&args[3], count - 3, &body, err);
    if (st == status_ok) {
        struct buf method;
        struct buf out;
        buf_init(&method, alloc_heap());
        buf_init(&out, alloc_heap());
        for (size_t i = 0; i < args[1].len; i++) {
            char c = args[1].ptr[i];
            buf_put_byte(&method, c >= 'a' && c <= 'z' ? (char)(c - 'a' + 'A') : c);
        }
        struct authclient_error e;
        st = authclient_openproject_request(auth_cancel(), buf_str(&method), buf_str(&path), buf_str(&body), &out, &e);
        st = cmd_answer(st, &out, &e, err);
        buf_drop(&method);
        buf_drop(&out);
    }
    buf_drop(&body);
    buf_drop(&path);
    return st;
}

STATUS static enum status cmd_bao(const str *args, size_t count, struct error *err) {
    str method = STR("");
    if (count >= 2) {
        static const str names[][2] = {
            {STR("get"), STR("GET")},       {STR("list"), STR("LIST")},       {STR("post"), STR("POST")},
            {STR("patch"), STR("PATCH")},   {STR("delete"), STR("DELETE")},
        };
        for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
            if (str_eq(args[1], names[i][0])) {
                method = names[i][1];
            }
        }
    }
    if (count < 3 || count > 4 || method.len == 0) {
        error_set(err, "bao get|list|post|patch|delete PATH [BODY-FILE | --body-stdin], PATH under /v1/ such as "
                       "secret/data/home/ntfy");
        return status_failed;
    }
    struct buf body;
    buf_init(&body, alloc_heap());
    enum status st = cmd_request_body(&args[3], count - 3, &body, err);
    if (st == status_ok) {
        struct buf out;
        buf_init(&out, alloc_heap());
        struct authclient_error e;
        st = authclient_bao_request(auth_cancel(), method, args[2], buf_str(&body), &out, &e);
        st = cmd_answer(st, &out, &e, err);
        buf_drop(&out);
    }
    buf_drop(&body);
    return st;
}

// `trust --write FILE`: the trust file this release declares (release/trust.json), written whole over
// the last one, as `source access --write` writes source's. converge's roles runs it each release for
// the home instance (AUT-21); nobody edits the file by hand.
STATUS static enum status cmd_trust(const str *args, size_t count, struct error *err) {
    if (count != 2 || !str_eq(args[0], STR("--write"))) {
        error_set(err, "trust --write FILE");
        return status_failed;
    }
    struct buf next;
    buf_init(&next, alloc_heap());
    buf_format(&next, "%.*s.new", (int)args[1].len, args[1].ptr);
    enum status st = platform_file_write(buf_str(&next), auth_trust_declared(), err);
    if (st == status_ok) {
        st = platform_file_rename(buf_str(&next), args[1], err);
    }
    buf_drop(&next);
    return st;
}

STATUS static enum status cmd_run(const struct auth_settings *settings, const str *args, size_t count,
                                  struct error *err) {
    if (count == 0) {
        error_set(err, USAGE);
        return status_failed;
    }
    str name = args[0];
    if (str_eq(name, STR("version"))) {
        cmd_version();
        return status_ok;
    }
    if (str_eq(name, STR("ssh-host"))) {
        return auth_cmd_ssh_host(&args[1], count - 1, err);
    }
    if (str_eq(name, STR("grant"))) {
        return cmd_grant(args, count, err);
    }
    if (str_eq(name, STR("enroll"))) {
        return cmd_enroll(args, count, err);
    }
    if (str_eq(name, STR("pc-cert"))) {
        return cmd_pc_cert(count, err);
    }
    if (str_eq(name, STR("user-login"))) {
        if (auth_user_login(err) != status_ok) {
            return status_failed;
        }
        auth_println(STR("Personal sign-in saved."));
        return status_ok;
    }
    if (str_eq(name, STR("whoami"))) {
        return cmd_whoami(args, count, err);
    }
    if (str_eq(name, STR("token"))) {
        return cmd_token(&args[1], count - 1, err);
    }
    if (str_eq(name, STR("tailnet"))) {
        return cmd_tailnet(settings, args, count, err);
    }
    if (str_eq(name, STR("azure"))) {
        return auth_cmd_azure(&args[1], count - 1, err);
    }
    if (str_eq(name, STR("break-glass"))) {
        return auth_cmd_break_glass(&args[1], count - 1, err);
    }
    if (str_eq(name, STR("give"))) {
        return auth_cmd_give(&args[1], count - 1, err);
    }
    if (str_eq(name, STR("agent-device"))) {
        return auth_cmd_agent_device(&args[1], count - 1, err);
    }
    if (str_eq(name, STR("cluster"))) {
        return auth_cmd_cluster(&args[1], count - 1, err);
    }
    if (str_eq(name, STR("approve")) || str_eq(name, STR("deny"))) {
        return auth_cmd_decide(name, &args[1], count - 1, err);
    }
    if (str_eq(name, STR("home-token"))) {
        return cmd_home_token(&args[1], count - 1, err);
    }
    if (str_eq(name, STR("ssh"))) {
        return auth_cmd_ssh(&args[1], count - 1, err);
    }
    if (str_eq(name, STR("op"))) {
        return cmd_op(args, count, err);
    }
    if (str_eq(name, STR("bao"))) {
        return cmd_bao(args, count, err);
    }
    if (str_eq(name, STR("git-credential"))) {
        return auth_cmd_git_credential(&args[1], count - 1, err);
    }
    if (str_eq(name, STR("--self-test")) && count == 1) {
        return auth_cmd_self_test(err);
    }
    if (str_eq(name, STR("serve"))) {
        return auth_cmd_serve(&args[1], count - 1, err);
    }
    if (str_eq(name, STR("import"))) {
        return auth_cmd_import(&args[1], count - 1, err);
    }
    if (str_eq(name, STR("make-key"))) {
        return auth_cmd_make_key(&args[1], count - 1, err);
    }
    if (str_eq(name, STR("trust"))) {
        return cmd_trust(&args[1], count - 1, err);
    }
    error_set(err, "unknown command");
    return status_failed;
}

int auth_run(const str *args, size_t count) {
    return auth_run_with(&(struct auth_settings){0}, args, count);
}

int auth_attached_exit_code;

int auth_run_with(const struct auth_settings *settings, const str *args, size_t count) {
    struct error err;
    auth_attached_exit_code = 0;
    if (cmd_run(settings, args, count, &err) == status_ok) {
        return 0;
    }
    // A program run attached (ssh) said its own failure; romaine-auth ends with its code, as ssh would.
    if (auth_attached_exit_code != 0) {
        return auth_attached_exit_code;
    }
    auth_eprintf("romaine-auth: %s\n", err.text);
    return 1;
}
