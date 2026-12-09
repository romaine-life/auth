// ssh-host (the Rust's client/ssh_host.rs, ssh_user.rs and ssh_system.rs): this host's sshd trusting
// auth's SSH CA for the explicit machine principals of an OS login, or with --user-scope the
// calling Unix account's own authorized_keys.
#include <stdlib.h>
#include <string.h>

#include <platform.h>

#include "auth_internal.h"

#define TRUST_START "# BEGIN auth.romaine.life machine trust"
#define TRUST_END "# END auth.romaine.life machine trust"
#define USER_TRUST_START "# BEGIN auth.romaine.life account trust"
#define USER_TRUST_END "# END auth.romaine.life account trust"

// A release job's certificate (AHT-231) carries RELEASE_PRINCIPAL and the force-command
// RELEASE_COMMAND, both fixed by auth. A host lists that principal only on a line that forces the
// same command and restricts everything else.
#define RELEASE_PREFIX "forgejo-release:"
#define RELEASE_PRINCIPAL "forgejo-release:at-update"
#define RELEASE_COMMAND_ESCAPED "\\\"C:\\Program Files\\at-home\\at-update\\current\\at-update.exe\\\" --task-run"

static bool host_alnum(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static bool host_lower_digit(char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

// Go's loginPattern, ^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}$.
static bool host_local_login(str s) {
    if (s.len == 0 || s.len > 64 || !host_alnum(s.ptr[0])) {
        return false;
    }
    for (size_t i = 1; i < s.len; i++) {
        char c = s.ptr[i];
        if (!host_alnum(c) && c != '.' && c != '_' && c != '@' && c != '-') {
            return false;
        }
    }
    return true;
}

bool auth_domain_login(str s) {
    size_t slash = str_find(s, STR("\\"));
    if (slash == s.len) {
        return false;
    }
    str d = str_slice(s, 0, slash);
    str u = str_slice(s, slash + 1, s.len - slash - 1);
    if (d.len == 0 || d.len > 15 || !host_alnum(d.ptr[0]) || u.len == 0 || u.len > 64 || !host_alnum(u.ptr[0])) {
        return false;
    }
    for (size_t i = 1; i < d.len; i++) {
        if (!host_alnum(d.ptr[i]) && d.ptr[i] != '-') {
            return false;
        }
    }
    for (size_t i = 1; i < u.len; i++) {
        char c = u.ptr[i];
        if (!host_alnum(c) && c != '.' && c != '_' && c != '-') {
            return false;
        }
    }
    return true;
}

bool auth_valid_login(str user) {
    return host_local_login(user) || auth_domain_login(user);
}

// Go's principalPattern, ^device:[A-Za-z0-9_-]+/[a-z0-9-]+@[a-z0-9.-]+/(.+)$: its group, the login.
static bool host_principal_login(str p, str *login) {
    if (!str_starts_with(p, STR("device:"))) {
        return false;
    }
    str rest = str_slice(p, 7, p.len - 7);
    size_t slash = str_find(rest, STR("/"));
    if (slash == rest.len || slash == 0) {
        return false;
    }
    for (size_t i = 0; i < slash; i++) {
        char c = rest.ptr[i];
        if (!host_alnum(c) && c != '_' && c != '-') {
            return false;
        }
    }
    rest = str_slice(rest, slash + 1, rest.len - slash - 1);
    size_t at = str_find(rest, STR("@"));
    if (at == rest.len || at == 0) {
        return false;
    }
    for (size_t i = 0; i < at; i++) {
        if (!host_lower_digit(rest.ptr[i]) && rest.ptr[i] != '-') {
            return false;
        }
    }
    rest = str_slice(rest, at + 1, rest.len - at - 1);
    slash = str_find(rest, STR("/"));
    if (slash == rest.len || slash == 0) {
        return false;
    }
    for (size_t i = 0; i < slash; i++) {
        char c = rest.ptr[i];
        if (!host_lower_digit(c) && c != '.' && c != '-') {
            return false;
        }
    }
    *login = str_slice(rest, slash + 1, rest.len - slash - 1);
    return login->len > 0 && str_find(*login, STR("\n")) == login->len;
}

// Go's hostNamePattern, ^[a-z0-9][a-z0-9.-]{0,252}$.
static bool host_valid_name(str s) {
    if (s.len == 0 || s.len > 253 || !host_lower_digit(s.ptr[0])) {
        return false;
    }
    for (size_t i = 1; i < s.len; i++) {
        char c = s.ptr[i];
        if (!host_lower_digit(c) && c != '.' && c != '-') {
            return false;
        }
    }
    return true;
}

// Every "\r\n" as "\n", appended to out.
static void host_unix_lines(struct buf *out, str s) {
    for (size_t i = 0; i < s.len; i++) {
        if (s.ptr[i] == '\r' && i + 1 < s.len && s.ptr[i + 1] == '\n') {
            continue;
        }
        buf_put_byte(out, s.ptr[i]);
    }
}

enum status auth_without_trust_block(str original, struct buf *out, struct error *err) {
    struct buf body;
    buf_init(&body, alloc_heap());
    host_unix_lines(&body, original);
    str b = buf_str(&body);
    size_t start = str_find(b, STR(TRUST_START));
    if (start == b.len) {
        buf_put(out, b);
        buf_drop(&body);
        return status_ok;
    }
    str tail = str_slice(b, start, b.len - start);
    size_t end = str_find(tail, STR(TRUST_END));
    if (end == tail.len) {
        buf_drop(&body);
        error_set(err, "incomplete managed SSH trust block");
        return status_failed;
    }
    struct buf joined;
    buf_init(&joined, alloc_heap());
    buf_put(&joined, str_slice(b, 0, start));
    size_t after = start + end + strlen(TRUST_END);
    buf_put(&joined, str_slice(b, after, b.len - after));
    str j = buf_str(&joined);
    size_t lead = 0;
    while (lead < j.len && j.ptr[lead] == '\n') {
        lead++;
    }
    buf_put(out, str_slice(j, lead, j.len - lead));
    buf_drop(&joined);
    buf_drop(&body);
    return status_ok;
}

// A path's backslashes as slashes, lower-cased (ASCII, as Go's ToLower for these names), into out.
static void host_folded_path(struct buf *out, str path) {
    struct buf slashed;
    buf_init(&slashed, alloc_heap());
    for (size_t i = 0; i < path.len; i++) {
        buf_put_byte(&slashed, path.ptr[i] == '\\' ? '/' : path.ptr[i]);
    }
    auth_to_lower(out, buf_str(&slashed));
    buf_drop(&slashed);
}

// Go's retiredGlimmungTrust: the hand-placed trust glimmung's remote-run harness used (SPIRELENS-101).
static bool host_retired_trust(str line, str root) {
    line = auth_trim_space(line);
    if (str_eq(line, STR("# auth.romaine.life is the sole SSH CA issuer (glimmung remote-host execution)"))) {
        return true;
    }
    struct decl_strs words = {0};
    auth_fields(line, &words, alloc_heap());
    bool retired = false;
    if (words.len == 2) {
        str value = words.items[1];
        while (value.len > 0 && value.ptr[0] == '"') {
            value = str_slice(value, 1, value.len - 1);
        }
        while (value.len > 0 && value.ptr[value.len - 1] == '"') {
            value.len--;
        }
        struct buf path;
        struct buf dir;
        buf_init(&path, alloc_heap());
        buf_init(&dir, alloc_heap());
        host_folded_path(&path, value);
        host_folded_path(&dir, root);
        buf_put_byte(&dir, '/');
        size_t base = dir.len;
        buf_put(&dir, STR("auth-ca.pub"));
        bool ca = auth_equal_fold_ascii(words.items[0], STR("TrustedUserCAKeys")) && str_eq(buf_str(&path), buf_str(&dir));
        dir.len = base;
        buf_put(&dir, STR("auth_principals/%u"));
        bool principals = auth_equal_fold_ascii(words.items[0], STR("AuthorizedPrincipalsFile")) &&
                          str_eq(buf_str(&path), buf_str(&dir));
        retired = ca || principals;
        buf_drop(&path);
        buf_drop(&dir);
    }
    decl_strs_drop(&words);
    return retired;
}

enum status auth_ssh_config(str original, str root, struct buf *out, struct error *err) {
    struct buf body;
    buf_init(&body, alloc_heap());
    if (auth_without_trust_block(original, &body, err) != status_ok) {
        buf_drop(&body);
        return status_failed;
    }
    // Without the retired trust's lines.
    struct buf kept;
    buf_init(&kept, alloc_heap());
    str rest = buf_str(&body);
    bool first = true;
    while (true) {
        size_t nl = str_find(rest, STR("\n"));
        str line = str_slice(rest, 0, nl);
        if (!host_retired_trust(line, root)) {
            if (!first) {
                buf_put_byte(&kept, '\n');
            }
            buf_put(&kept, line);
            first = false;
        }
        if (nl == rest.len) {
            break;
        }
        rest = str_slice(rest, nl + 1, rest.len - nl - 1);
    }
    buf_drop(&body);
    // Anything else naming a CA or principals stops the install.
    rest = buf_str(&kept);
    while (true) {
        size_t nl = str_find(rest, STR("\n"));
        str line = str_slice(rest, 0, nl);
        struct decl_strs words = {0};
        auth_fields(line, &words, alloc_heap());
        bool named = words.len > 0 && (auth_equal_fold_ascii(words.items[0], STR("TrustedUserCAKeys")) ||
                                       auth_equal_fold_ascii(words.items[0], STR("AuthorizedPrincipalsFile")));
        decl_strs_drop(&words);
        if (named) {
            buf_drop(&kept);
            error_set(err, "existing SSH CA/principal configuration must be reconciled before installing machine "
                           "trust");
            return status_failed;
        }
        if (nl == rest.len) {
            break;
        }
        rest = str_slice(rest, nl + 1, rest.len - nl - 1);
    }
    struct buf path;
    buf_init(&path, alloc_heap());
    for (size_t i = 0; i < root.len; i++) {
        buf_put_byte(&path, root.ptr[i] == '\\' ? '/' : root.ptr[i]);
    }
    buf_format(out,
               TRUST_START "\nTrustedUserCAKeys \"%.*s/romaine-ca.pub\"\nAuthorizedPrincipalsFile "
                           "\"%.*s/romaine-principals/%%u\"\n" TRUST_END "\n",
               (int)path.len, path.ptr, (int)path.len, path.ptr);
    buf_put(out, buf_str(&kept));
    buf_drop(&path);
    buf_drop(&kept);
    return status_ok;
}

enum status auth_validate_principals(str user, const str *principals, size_t count, str hostname, const str *names,
                                     size_t name_count, struct error *err) {
    if (!auth_valid_login(user) || count == 0) {
        error_set(err, "an OS user and explicit machine principals are required");
        return status_failed;
    }
    // The hosts as "@<name>/": its full, short and .local names, and the names given.
    struct buf host;
    buf_init(&host, alloc_heap());
    auth_to_lower(&host, hostname);
    str full = buf_str(&host);
    str shortname = str_slice(full, 0, str_find(full, STR(".")));
    struct decl_strs hosts = {0};
    struct buf storage[3];
    for (size_t i = 0; i < 3; i++) {
        buf_init(&storage[i], alloc_heap());
    }
    buf_format(&storage[0], "@%.*s/", (int)full.len, full.ptr);
    buf_format(&storage[1], "@%.*s/", (int)shortname.len, shortname.ptr);
    buf_format(&storage[2], "@%.*s.local/", (int)shortname.len, shortname.ptr);
    struct buf given;
    buf_init(&given, alloc_heap());
    enum status st = status_ok;
    for (size_t i = 0; i < name_count && st == status_ok; i++) {
        struct buf lower;
        buf_init(&lower, alloc_heap());
        auth_to_lower(&lower, names[i]);
        if (!host_valid_name(buf_str(&lower))) {
            error_set(err, "invalid host name");
            st = status_failed;
        } else {
            buf_format(&given, "@%.*s/\n", (int)lower.len, lower.ptr);
        }
        buf_drop(&lower);
    }
    for (size_t i = 0; i < count && st == status_ok; i++) {
        str login = STR("");
        if (!host_principal_login(principals[i], &login) || !auth_valid_login(login) || !str_eq(login, user)) {
            error_set(err, "invalid or mismatched SSH principal");
            st = status_failed;
            break;
        }
        bool named = false;
        for (size_t h = 0; h < 3 && !named; h++) {
            named = str_find(principals[i], buf_str(&storage[h])) < principals[i].len;
        }
        str rest = buf_str(&given);
        while (!named && rest.len > 0) {
            size_t nl = str_find(rest, STR("\n"));
            named = str_find(principals[i], str_slice(rest, 0, nl)) < principals[i].len;
            rest = str_slice(rest, nl + 1, rest.len - nl - 1);
        }
        if (!named) {
            error_set(err, "SSH principal names another host");
            st = status_failed;
        }
    }
    decl_strs_drop(&hosts);
    for (size_t i = 0; i < 3; i++) {
        buf_drop(&storage[i]);
    }
    buf_drop(&given);
    buf_drop(&host);
    return st;
}

void auth_release_principal_line(struct buf *out) {
    buf_put(out, STR("command=\"" RELEASE_COMMAND_ESCAPED "\",restrict " RELEASE_PRINCIPAL));
}

void auth_principal_lines(str data, struct decl_strs *lines, struct allocator *a) {
    str rest = data;
    while (true) {
        size_t nl = str_find(rest, STR("\n"));
        str line = auth_trim_space(str_slice(rest, 0, nl));
        if (str_find(line, STR(RELEASE_PREFIX)) < line.len) {
            *DECL_PUSH(*lines, a) = line;
        } else {
            auth_fields(line, lines, a);
        }
        if (nl == rest.len) {
            break;
        }
        rest = str_slice(rest, nl + 1, rest.len - nl - 1);
    }
}

// Go's principalLineParts: a principals line split into its options and its principal the way
// sshd does. *count options at most 8 are kept.
static void host_line_parts(str line, str *options, size_t *count, str *principal) {
    bool quoted = false;
    size_t start = 0;
    *count = 0;
    for (size_t i = 0; i < line.len; i++) {
        char c = line.ptr[i];
        if (c == '\\' && quoted && i + 1 < line.len && line.ptr[i + 1] == '"') {
            i++;
        } else if (c == '"') {
            quoted = !quoted;
        } else if (c == ',' && !quoted) {
            if (*count < 8) {
                options[*count] = str_slice(line, start, i - start);
            }
            (*count)++;
            start = i + 1;
        } else if ((c == ' ' || c == '\t') && !quoted) {
            if (*count < 8) {
                options[*count] = str_slice(line, start, i - start);
            }
            (*count)++;
            *principal = auth_trim_space(str_slice(line, i, line.len - i));
            return;
        }
    }
    *count = 0;
    *principal = line;
}

enum status auth_validate_release_line(str line, struct error *err) {
    str options[8];
    size_t count = 0;
    str principal = STR("");
    host_line_parts(line, options, &count, &principal);
    if (!str_eq(principal, STR(RELEASE_PRINCIPAL))) {
        error_set(err, "unknown release principal");
        return status_failed;
    }
    str command = STR("command=\"" RELEASE_COMMAND_ESCAPED "\"");
    if (count != 2 || !((str_eq(options[0], command) && str_eq(options[1], STR("restrict"))) ||
                        (str_eq(options[0], STR("restrict")) && str_eq(options[1], command)))) {
        struct buf want;
        buf_init(&want, alloc_heap());
        auth_release_principal_line(&want);
        error_set(err, "the release principal is installed only as: %.*s", (int)want.len, want.ptr);
        buf_drop(&want);
        return status_failed;
    }
    return status_ok;
}

enum status auth_validate_host_principals(str user, const str *lines, size_t count, str hostname, const str *names,
                                          size_t name_count, struct error *err) {
    struct decl_strs machines = {0};
    size_t release = 0;
    enum status st = status_ok;
    for (size_t i = 0; i < count && st == status_ok; i++) {
        if (str_find(lines[i], STR(RELEASE_PREFIX)) == lines[i].len) {
            *DECL_PUSH(machines, alloc_heap()) = lines[i];
            continue;
        }
        st = auth_validate_release_line(lines[i], err);
        if (st == status_ok && ++release > 1) {
            error_set(err, "the release principal is listed twice");
            st = status_failed;
        }
    }
    if (st == status_ok) {
        st = auth_validate_principals(user, machines.items, machines.len, hostname, names, name_count, err);
    }
    decl_strs_drop(&machines);
    return st;
}

enum status auth_fetch_ssh_ca(uint8_t key[32], struct error *err) {
    struct netclient_request req = {
        .method = STR("GET"),
        .url = STR(AUTHCLIENT_BASE_URL "/api/ssh/ca"),
        .cancel = auth_cancel(),
    };
    struct netclient_response *res = nullptr;
    struct netclient_error nerr;
    if (netclient_send(auth_request_client(), &req, &res, &nerr) != status_ok) {
        str detail = netclient_error_detail(&nerr);
        error_set(err, "cannot fetch auth's SSH CA public key: %.*s", (int)detail.len, detail.ptr);
        return status_failed;
    }
    if (netclient_response_status(res) != 200) {
        netclient_response_free(res);
        error_set(err, "auth's SSH CA is not configured");
        return status_failed;
    }
    struct buf ca;
    buf_init(&ca, alloc_heap());
    enum status st = auth_read_up_to(res, 16384, &ca, err);
    netclient_response_free(res);
    if (st == status_ok) {
        str rest = STR("");
        if (auth_parse_authorized_key(buf_str(&ca), key, &rest) != auth_key_ed25519 ||
            auth_trim_space(rest).len != 0) {
            error_set(err, "invalid SSH CA public key");
            st = status_failed;
        }
    }
    buf_drop(&ca);
    return st;
}

void auth_principals_path_on(str os, str root, str user, struct buf *out) {
    struct buf login;
    buf_init(&login, alloc_heap());
    bool windows = str_eq(os, STR("windows"));
    if (windows) {
        auth_to_lower(&login, user);
    } else {
        buf_put(&login, user);
    }
    struct buf dir;
    buf_init(&dir, alloc_heap());
    platform_path_join(&dir, root, STR("romaine-principals"));
    str l = buf_str(&login);
    if (windows && auth_domain_login(l)) {
        size_t slash = str_find(l, STR("\\"));
        struct buf folder;
        buf_init(&folder, alloc_heap());
        platform_path_join(&folder, buf_str(&dir), str_slice(l, 0, slash));
        platform_path_join(out, buf_str(&folder), str_slice(l, slash + 1, l.len - slash - 1));
        buf_drop(&folder);
    } else {
        platform_path_join(out, buf_str(&dir), l);
    }
    buf_drop(&dir);
    buf_drop(&login);
}

static void host_principals_path(str root, str user, struct buf *out) {
    auth_principals_path_on(auth_os_windows() ? STR("windows") : STR("linux"), root, user, out);
}

// Go's hostPaths: the host's sshd configuration folder and sshd program.
STATUS static enum status host_paths(struct buf *root, struct buf *sshd, struct error *err) {
    if (!auth_os_windows()) {
        buf_put(root, STR("/etc/ssh"));
        buf_put(sshd, STR("/usr/sbin/sshd"));
        return status_ok;
    }
    struct buf data;
    buf_init(&data, alloc_heap());
    if (auth_os_program_data(&data, err) != status_ok) {
        buf_drop(&data);
        return status_failed;
    }
    platform_path_join(root, buf_str(&data), STR("ssh"));
    buf_drop(&data);
    struct buf system;
    buf_init(&system, alloc_heap());
    (void)platform_env(platform_env_systemroot, &system);
    buf_put(&system, STR("\\System32\\OpenSSH"));
    platform_path_join(sshd, buf_str(&system), STR("sshd.exe"));
    buf_drop(&system);
    return status_ok;
}

// --- Writing host files -------------------------------------------------------------------------------------

// A file made beside path, named prefix and a random number (Go's CreateTemp), open in *file.
STATUS static enum status host_create_temp(str dir, const char *prefix, struct buf *name, struct platform_file *file,
                                    struct error *err) {
    for (int i = 0; i < 10000; i++) {
        uint32_t r = 0;
        if (platform_random(&r, sizeof r, err) != status_ok) {
            return status_failed;
        }
        struct buf base;
        buf_init(&base, alloc_heap());
        buf_format(&base, "%s%u", prefix, (unsigned)r);
        buf_clear(name);
        platform_path_join(name, dir, buf_str(&base));
        buf_drop(&base);
        if (platform_file_exists(buf_str(name))) {
            continue;
        }
        return platform_file_open(buf_str(name), platform_open_new, file, err);
    }
    error_set(err, "createtemp %.*s: too many tries", (int)dir.len, dir.ptr);
    return status_failed;
}

// Go's writeHostFile: written beside its place, protected, and renamed into it.
STATUS static enum status host_write_file(str path, str data, struct error *err) {
    struct buf name;
    buf_init(&name, alloc_heap());
    struct platform_file file;
    if (host_create_temp(platform_path_parent(path), ".ssh-trust-", &name, &file, err) != status_ok) {
        buf_drop(&name);
        return status_failed;
    }
    enum status st = auth_os_protect_host_path(buf_str(&name), false, err);
    if (st == status_ok) {
        st = platform_file_write_all(file, data, err);
    }
    platform_file_close(&file);
    if (st == status_ok) {
        st = platform_file_rename(buf_str(&name), path, err);
    }
    if (st != status_ok) {
        struct error ignored;
        (void)platform_file_remove(buf_str(&name), &ignored);
    }
    buf_drop(&name);
    return st;
}

STATUS static enum status host_remove_if_there(str path, struct error *err) {
    if (!platform_file_exists(path)) {
        return status_ok;
    }
    if (platform_is_dir(path)) {
        return platform_dir_remove(path, err);
    }
    return platform_file_remove(path, err);
}

// --- sshd ---------------------------------------------------------------------------------------------------

// sshd -t on a configuration, through the outsider door, its combined output appended to out.
STATUS static enum status auth_sshd_check(str sshd, str config, struct netclient_cancel *cancel, struct buf *out,
                                          struct error *err) {
    str args[] = {STR("-t"), STR("-f"), config};
    struct platform_spawn spawn = {
        .run = platform_run_outsider,
        .outsider = sshd,
        .args = args,
        .arg_count = 3,
        .hidden = true,
    };
    return auth_outsider_run(&spawn, cancel, auth_output_captured, out, err);
}

// systemctl reload on Linux, through the outsider door, its output on this program's stdout.
STATUS static enum status auth_systemctl_reload(str systemctl, str unit, struct netclient_cancel *cancel,
                                                struct error *err) {
    str args[] = {STR("reload"), unit};
    struct platform_spawn spawn = {
        .run = platform_run_outsider,
        .outsider = systemctl,
        .args = args,
        .arg_count = 2,
    };
    return auth_outsider_run(&spawn, cancel, auth_output_stdout, nullptr, err);
}

// Go's reloadSSH: the service manager on Windows, systemd on Linux, nothing on macOS.
STATUS static enum status host_reload_ssh(struct netclient_cancel *cancel, struct error *err) {
    bool systemd = false;
    if (auth_os_reload_sshd(cancel, &systemd, err) != status_ok) {
        return status_failed;
    }
    if (!systemd) {
        return status_ok;
    }
    static const str units[] = {STR("ssh.service"), STR("sshd.service")};
    for (size_t i = 0; i < 2; i++) {
        struct buf path;
        buf_init(&path, alloc_heap());
        struct error lerr;
        bool found = auth_os_look_path(STR("systemctl"), &path, &lerr) == status_ok;
        bool reloaded = found && auth_systemctl_reload(buf_str(&path), units[i], cancel, &lerr) == status_ok;
        buf_drop(&path);
        if (reloaded) {
            return status_ok;
        }
    }
    error_set(err, "SSH configuration installed but systemd could not reload ssh/sshd");
    return status_failed;
}

// Go's applySSHConfig: a new sshd_config checked with sshd, written, and the listener reloaded,
// the original restored if the reload fails.
STATUS static enum status host_apply_config(str sshd, str path, str original, str config, struct error *err) {
    struct buf name;
    buf_init(&name, alloc_heap());
    struct platform_file file;
    if (host_create_temp(platform_path_parent(path), "sshd-check-", &name, &file, err) != status_ok) {
        buf_drop(&name);
        return status_failed;
    }
    enum status st = platform_file_write_all(file, config, err);
    platform_file_close(&file);
    if (st == status_ok) {
        struct netclient_cancel *check = netclient_cancel_child_with_timeout(auth_cancel(), 10'000);
        struct buf out;
        buf_init(&out, alloc_heap());
        struct error check_err;
        if (auth_sshd_check(sshd, buf_str(&name), check, &out, &check_err) != status_ok) {
            str why = auth_trim_space(buf_str(&out));
            error_set(err, "SSH configuration refused: %.*s", (int)why.len, why.ptr);
            st = status_failed;
        }
        buf_drop(&out);
        netclient_cancel_unref(check);
    }
    struct error ignored;
    (void)platform_file_remove(buf_str(&name), &ignored);
    buf_drop(&name);
    if (st != status_ok) {
        return status_failed;
    }
    if (host_write_file(path, config, err) != status_ok) {
        return status_failed;
    }
    struct error reload_err;
    if (host_reload_ssh(auth_cancel(), &reload_err) == status_ok) {
        return status_ok;
    }
    struct error rollback;
    if (host_write_file(path, original, &rollback) != status_ok) {
        error_set(err, "SSH reload and config restore failed: %s", rollback.text);
        return status_failed;
    }
    struct netclient_cancel *recovery = netclient_cancel_with_timeout(20'000);
    struct error recovery_err;
    st = host_reload_ssh(recovery, &recovery_err);
    netclient_cancel_unref(recovery);
    if (st != status_ok) {
        error_set(err, "SSH config restored but listener recovery failed: %s", recovery_err.text);
        return status_failed;
    }
    error_set(err, "SSH config restored after reload failure: %s", reload_err.text);
    return status_failed;
}

// --- The host trust ----------------------------------------------------------------------------------------

// Go's hostTrust: the trust wanted for one OS login.
struct host_trust {
    struct buf root;
    struct buf sshd;
    struct buf user;
    struct buf original;
    struct buf config;
    struct buf ca;
    struct buf principals;
};

static void host_trust_drop(struct host_trust *t) {
    buf_drop(&t->root);
    buf_drop(&t->sshd);
    buf_drop(&t->user);
    buf_drop(&t->original);
    buf_drop(&t->config);
    buf_drop(&t->ca);
    buf_drop(&t->principals);
}

STATUS static enum status host_wanted(str user, const str *principals, size_t count, const str *names, size_t name_count,
                               struct host_trust *t, struct error *err) {
    buf_init(&t->root, alloc_heap());
    buf_init(&t->sshd, alloc_heap());
    buf_init(&t->user, alloc_heap());
    buf_init(&t->original, alloc_heap());
    buf_init(&t->config, alloc_heap());
    buf_init(&t->ca, alloc_heap());
    buf_init(&t->principals, alloc_heap());
    if (auth_os_require_host_admin(err) != status_ok) {
        return status_failed;
    }
    struct buf host;
    buf_init(&host, alloc_heap());
    platform_hostname(&host);
    enum status st = auth_validate_host_principals(user, principals, count, buf_str(&host), names, name_count, err);
    buf_drop(&host);
    if (st != status_ok || host_paths(&t->root, &t->sshd, err) != status_ok) {
        return status_failed;
    }
    struct buf config_path;
    buf_init(&config_path, alloc_heap());
    platform_path_join(&config_path, buf_str(&t->root), STR("sshd_config"));
    struct buf raw;
    buf_init(&raw, alloc_heap());
    st = platform_file_read(buf_str(&config_path), &raw, err);
    buf_drop(&config_path);
    if (st == status_ok) {
        auth_lossy_utf8(buf_str(&raw), &t->original);
        st = auth_ssh_config(buf_str(&t->original), buf_str(&t->root), &t->config, err);
    }
    buf_drop(&raw);
    if (st != status_ok) {
        return status_failed;
    }
    uint8_t key[32];
    if (auth_fetch_ssh_ca(key, err) != status_ok) {
        return status_failed;
    }
    if (auth_os_windows()) {
        auth_to_lower(&t->user, user);
    } else {
        buf_put(&t->user, user);
    }
    auth_join(&t->principals, principals, count, STR("\n"));
    buf_put_byte(&t->principals, '\n');
    auth_authorized_key_line(&t->ca, key);
    return status_ok;
}

// Whether the file at path holds exactly want.
static bool host_file_is(str path, str want) {
    struct buf have;
    buf_init(&have, alloc_heap());
    struct error err;
    bool same = platform_file_read(path, &have, &err) == status_ok && str_eq(buf_str(&have), want);
    buf_drop(&have);
    return same;
}

// Go's differences: each part of the installed trust that is not as wanted, one per line.
static void host_differences(const struct host_trust *t, struct buf *out) {
    struct buf path;
    buf_init(&path, alloc_heap());
    platform_path_join(&path, buf_str(&t->root), STR("romaine-ca.pub"));
    bool first = true;
    if (!host_file_is(buf_str(&path), buf_str(&t->ca))) {
        buf_put(out, STR("SSH CA key"));
        first = false;
    }
    buf_clear(&path);
    host_principals_path(buf_str(&t->root), buf_str(&t->user), &path);
    if (!host_file_is(buf_str(&path), buf_str(&t->principals))) {
        buf_format(out, "%sprincipals for %.*s", first ? "" : "\n", (int)t->user.len, t->user.ptr);
        first = false;
    }
    if (!str_eq(buf_str(&t->original), buf_str(&t->config))) {
        buf_format(out, "%ssshd_config trust block", first ? "" : "\n");
    }
    buf_drop(&path);
}

STATUS static enum status host_trust_differences(str user, const str *principals, size_t count, const str *names,
                                          size_t name_count, struct buf *out, struct error *err) {
    struct host_trust t;
    enum status st = host_wanted(user, principals, count, names, name_count, &t, err);
    if (st == status_ok) {
        host_differences(&t, out);
    }
    host_trust_drop(&t);
    return st;
}

STATUS static enum status host_install(str user, const str *principals, size_t count, const str *names, size_t name_count,
                                struct error *err) {
    struct host_trust t;
    struct buf path;
    struct buf dir;
    struct buf file;
    struct buf backup;
    buf_init(&path, alloc_heap());
    buf_init(&dir, alloc_heap());
    buf_init(&file, alloc_heap());
    buf_init(&backup, alloc_heap());
    enum status st = host_wanted(user, principals, count, names, name_count, &t, err);
    if (st != status_ok) {
        goto done;
    }
    str root = buf_str(&t.root);
    platform_path_join(&path, root, STR("sshd_config"));
    platform_path_join(&dir, root, STR("romaine-principals"));
    st = platform_dir_create_all(buf_str(&dir), err);
    if (st == status_ok) {
        st = auth_os_protect_host_path(buf_str(&dir), true, err);
    }
    if (st != status_ok) {
        goto done;
    }
    struct buf ca_path;
    buf_init(&ca_path, alloc_heap());
    platform_path_join(&ca_path, root, STR("romaine-ca.pub"));
    st = host_write_file(buf_str(&ca_path), buf_str(&t.ca), err);
    buf_drop(&ca_path);
    if (st != status_ok) {
        goto done;
    }
    host_principals_path(root, buf_str(&t.user), &file);
    str folder = platform_path_parent(buf_str(&file));
    if (!str_eq(folder, buf_str(&dir))) {
        st = platform_dir_create_all(folder, err);
        if (st == status_ok) {
            st = auth_os_protect_host_path(folder, true, err);
        }
        if (st != status_ok) {
            goto done;
        }
    }
    st = host_write_file(buf_str(&file), buf_str(&t.principals), err);
    if (st != status_ok) {
        goto done;
    }
    if (str_eq(buf_str(&t.original), buf_str(&t.config))) {
        goto done;
    }
    buf_put(&backup, buf_str(&path));
    buf_put(&backup, STR(".before-romaine"));
    if (!platform_file_exists(buf_str(&backup))) {
        struct platform_file f;
        st = platform_file_open(buf_str(&backup), platform_open_private, &f, err);
        if (st != status_ok) {
            goto done;
        }
        st = platform_file_write_all(f, buf_str(&t.original), err);
        platform_file_close(&f);
        if (st != status_ok) {
            goto done;
        }
    }
    st = host_apply_config(buf_str(&t.sshd), buf_str(&path), buf_str(&t.original), buf_str(&t.config), err);
    if (st != status_ok) {
        goto done;
    }
    // The retired trust's files go once sshd no longer names them.
    struct buf retired;
    buf_init(&retired, alloc_heap());
    platform_path_join(&retired, root, STR("auth-ca.pub"));
    st = host_remove_if_there(buf_str(&retired), err);
    buf_clear(&retired);
    platform_path_join(&retired, root, STR("auth_principals"));
    if (st == status_ok && platform_file_exists(buf_str(&retired))) {
        st = platform_dir_remove_all(buf_str(&retired), err);
    }
    buf_drop(&retired);
done:
    host_trust_drop(&t);
    buf_drop(&path);
    buf_drop(&dir);
    buf_drop(&file);
    buf_drop(&backup);
    return st;
}

static int host_compare_names(const void *a, const void *b) {
    const struct buf *x = a;
    const struct buf *y = b;
    return str_compare(buf_str(x), buf_str(y));
}

enum status auth_installed_logins(str root, struct buf *names, struct decl_strs *logins, struct error *err) {
    struct buf dir;
    buf_init(&dir, alloc_heap());
    platform_path_join(&dir, root, STR("romaine-principals"));
    if (!platform_is_dir(buf_str(&dir))) {
        buf_drop(&dir);
        return status_ok;
    }
    struct platform_buf_list entries;
    platform_buf_list_init(&entries, alloc_heap());
    if (platform_dir_list(buf_str(&dir), &entries, err) != status_ok) {
        platform_buf_list_drop(&entries);
        buf_drop(&dir);
        return status_failed;
    }
    // Go's ReadDir sorts by name.
    qsort(entries.items, entries.len, sizeof entries.items[0], host_compare_names);
    // The logins as lines of names, then split, so names may grow.
    enum status st = status_ok;
    for (size_t i = 0; i < entries.len && st == status_ok; i++) {
        str name = buf_str(&entries.items[i]);
        if (name.len > 0 && name.ptr[0] == '.') {
            continue;
        }
        struct buf path;
        buf_init(&path, alloc_heap());
        platform_path_join(&path, buf_str(&dir), name);
        bool exists = false;
        if (auth_os_lstat_regular(buf_str(&path), &exists)) {
            buf_put(names, name);
            buf_put_byte(names, '\n');
        } else if (auth_os_is_real_dir(buf_str(&path))) {
            // A domain's folder holds its accounts' files: each is the login domain\user.
            struct platform_buf_list accounts;
            platform_buf_list_init(&accounts, alloc_heap());
            st = platform_dir_list(buf_str(&path), &accounts, err);
            if (st == status_ok) {
                qsort(accounts.items, accounts.len, sizeof accounts.items[0], host_compare_names);
            }
            for (size_t k = 0; k < accounts.len && st == status_ok; k++) {
                struct buf account;
                buf_init(&account, alloc_heap());
                platform_path_join(&account, buf_str(&path), buf_str(&accounts.items[k]));
                struct buf login;
                buf_init(&login, alloc_heap());
                buf_format(&login, "%.*s\\%.*s", (int)name.len, name.ptr, (int)accounts.items[k].len,
                           accounts.items[k].ptr);
                bool there = false;
                if (auth_os_lstat_regular(buf_str(&account), &there) && auth_domain_login(buf_str(&login))) {
                    buf_put(names, buf_str(&login));
                    buf_put_byte(names, '\n');
                }
                buf_drop(&login);
                buf_drop(&account);
            }
            platform_buf_list_drop(&accounts);
        }
        buf_drop(&path);
    }
    platform_buf_list_drop(&entries);
    buf_drop(&dir);
    if (st == status_ok) {
        str rest = buf_str(names);
        while (rest.len > 0) {
            size_t nl = str_find(rest, STR("\n"));
            *DECL_PUSH(*logins, alloc_heap()) = str_slice(rest, 0, nl);
            rest = str_slice(rest, nl + 1, rest.len - nl - 1);
        }
    }
    return st;
}

enum status auth_remove_host_trust(str root, str user, auth_apply_fn *apply, void *ctx, struct error *err) {
    if (!auth_valid_login(user)) {
        error_set(err, "an OS user is required");
        return status_failed;
    }
    struct buf dir;
    struct buf file;
    buf_init(&dir, alloc_heap());
    buf_init(&file, alloc_heap());
    platform_path_join(&dir, root, STR("romaine-principals"));
    host_principals_path(root, user, &file);
    enum status st = host_remove_if_there(buf_str(&file), err);
    // A domain's folder goes with its last account's file.
    str folder = platform_path_parent(buf_str(&file));
    if (st == status_ok && !str_eq(folder, buf_str(&dir)) && platform_is_dir(folder)) {
        struct platform_buf_list left;
        platform_buf_list_init(&left, alloc_heap());
        struct error lerr;
        if (platform_dir_list(folder, &left, &lerr) == status_ok && left.len == 0) {
            st = platform_dir_remove(folder, err);
        }
        platform_buf_list_drop(&left);
    }
    struct buf names;
    buf_init(&names, alloc_heap());
    struct decl_strs logins = {0};
    if (st == status_ok) {
        st = auth_installed_logins(root, &names, &logins, err);
    }
    if (st == status_ok && logins.len == 0) {
        struct buf path;
        struct buf raw;
        struct buf original;
        struct buf config;
        buf_init(&path, alloc_heap());
        buf_init(&raw, alloc_heap());
        buf_init(&original, alloc_heap());
        buf_init(&config, alloc_heap());
        platform_path_join(&path, root, STR("sshd_config"));
        st = platform_file_read(buf_str(&path), &raw, err);
        if (st == status_ok) {
            auth_lossy_utf8(buf_str(&raw), &original);
            st = auth_without_trust_block(buf_str(&original), &config, err);
        }
        if (st == status_ok && !str_eq(buf_str(&config), buf_str(&original))) {
            st = apply(ctx, buf_str(&path), buf_str(&original), buf_str(&config), err);
        }
        if (st == status_ok) {
            struct buf ca;
            buf_init(&ca, alloc_heap());
            platform_path_join(&ca, root, STR("romaine-ca.pub"));
            st = host_remove_if_there(buf_str(&ca), err);
            buf_drop(&ca);
        }
        if (st == status_ok) {
            st = host_remove_if_there(buf_str(&dir), err);
        }
        buf_drop(&path);
        buf_drop(&raw);
        buf_drop(&original);
        buf_drop(&config);
    }
    decl_strs_drop(&logins);
    buf_drop(&names);
    buf_drop(&dir);
    buf_drop(&file);
    return st;
}

STATUS static enum status host_apply_for_remove(void *ctx, str path, str original, str config, struct error *err) {
    return host_apply_config(buf_str(ctx), path, original, config, err);
}

// --- The account's own trust (ssh-user.go) -------------------------------------------------------------------

enum status auth_ssh_authorized_keys(str original, const uint8_t key[32], const str *principals, size_t count,
                                     struct buf *out, struct error *err) {
    str text = original;
    if (str_ends_with(text, STR("\n"))) {
        text.len--;
    }
    bool in_block = false;
    bool seen = false;
    bool first = true;
    struct buf body;
    buf_init(&body, alloc_heap());
    str rest = text;
    while (true) {
        size_t nl = str_find(rest, STR("\n"));
        str line = str_slice(rest, 0, nl);
        str bare = str_ends_with(line, STR("\r")) ? str_slice(line, 0, line.len - 1) : line;
        if (str_eq(bare, STR(USER_TRUST_START))) {
            if (in_block || seen) {
                buf_drop(&body);
                error_set(err, "duplicate managed SSH account trust block");
                return status_failed;
            }
            in_block = true;
            seen = true;
        } else if (str_eq(bare, STR(USER_TRUST_END))) {
            if (!in_block) {
                buf_drop(&body);
                error_set(err, "incomplete managed SSH account trust block");
                return status_failed;
            }
            in_block = false;
        } else if (!in_block) {
            if (!first) {
                buf_put_byte(&body, '\n');
            }
            buf_put(&body, line);
            first = false;
        }
        if (nl == rest.len) {
            break;
        }
        rest = str_slice(rest, nl + 1, rest.len - nl - 1);
    }
    if (in_block) {
        buf_drop(&body);
        error_set(err, "incomplete managed SSH account trust block");
        return status_failed;
    }
    buf_put(out, buf_str(&body));
    if (body.len > 0 && !str_ends_with(buf_str(&body), STR("\n"))) {
        buf_put_byte(out, '\n');
    }
    buf_drop(&body);
    buf_put(out, STR(USER_TRUST_START "\ncert-authority,principals=\""));
    auth_join(out, principals, count, STR(","));
    buf_put(out, STR("\" "));
    struct buf line;
    buf_init(&line, alloc_heap());
    auth_authorized_key_line(&line, key);
    buf_put(out, auth_trim_space(buf_str(&line)));
    buf_drop(&line);
    buf_put(out, STR("\n" USER_TRUST_END "\n"));
    return status_ok;
}

STATUS static enum status host_write_user_trust(str home, const uint8_t key[32], const str *principals, size_t count,
                                         struct error *err) {
    struct buf dir;
    struct buf path;
    struct buf original;
    struct buf lossy;
    struct buf body;
    struct buf name;
    buf_init(&dir, alloc_heap());
    buf_init(&path, alloc_heap());
    buf_init(&original, alloc_heap());
    buf_init(&lossy, alloc_heap());
    buf_init(&body, alloc_heap());
    buf_init(&name, alloc_heap());
    platform_path_join(&dir, home, STR(".ssh"));
    enum status st = status_ok;
    if (!platform_file_exists(buf_str(&dir))) {
        st = platform_dir_create_all(buf_str(&dir), err);
    }
    if (st == status_ok && !auth_os_is_real_dir(buf_str(&dir))) {
        error_set(err, "SSH directory must be a real directory");
        st = status_failed;
    }
    if (st == status_ok) {
        st = auth_os_chmod(buf_str(&dir), 0700, err);
    }
    if (st == status_ok) {
        platform_path_join(&path, buf_str(&dir), STR("authorized_keys"));
        bool exists = false;
        bool regular = auth_os_lstat_regular(buf_str(&path), &exists);
        if (exists && !regular) {
            error_set(err, "authorized_keys must be a regular file");
            st = status_failed;
        } else if (exists) {
            st = platform_file_read(buf_str(&path), &original, err);
        }
    }
    if (st == status_ok) {
        auth_lossy_utf8(buf_str(&original), &lossy);
        st = auth_ssh_authorized_keys(buf_str(&lossy), key, principals, count, &body, err);
    }
    if (st == status_ok) {
        struct platform_file file;
        st = host_create_temp(buf_str(&dir), ".romaine-trust-", &name, &file, err);
        if (st == status_ok) {
            st = platform_file_write_all(file, buf_str(&body), err);
            platform_file_close(&file);
            if (st == status_ok) {
                st = platform_file_rename(buf_str(&name), buf_str(&path), err);
            }
            if (st != status_ok) {
                struct error ignored;
                (void)platform_file_remove(buf_str(&name), &ignored);
            }
        }
    }
    buf_drop(&dir);
    buf_drop(&path);
    buf_drop(&original);
    buf_drop(&lossy);
    buf_drop(&body);
    buf_drop(&name);
    return st;
}

// Go's InstallSSHUserTrust: only the named principals authorized for the calling Unix account.
STATUS static enum status host_install_user_trust(str user, const str *principals, size_t count, struct error *err) {
    if (auth_os_windows()) {
        error_set(err, "account SSH trust requires macOS or Linux");
        return status_failed;
    }
    struct buf login;
    buf_init(&login, alloc_heap());
    if (!platform_user_name(platform_uid(), &login)) {
        buf_drop(&login);
        error_set(err, "cannot determine current OS login");
        return status_failed;
    }
    bool same = str_eq(user, auth_trim_space(buf_str(&login)));
    buf_drop(&login);
    if (!same) {
        error_set(err, "account SSH trust can only be installed for the current OS login");
        return status_failed;
    }
    struct buf host;
    buf_init(&host, alloc_heap());
    platform_hostname(&host);
    enum status st = auth_validate_principals(user, principals, count, buf_str(&host), nullptr, 0, err);
    buf_drop(&host);
    if (st != status_ok) {
        return status_failed;
    }
    uint8_t key[32];
    if (auth_fetch_ssh_ca(key, err) != status_ok) {
        return status_failed;
    }
    struct buf home;
    buf_init(&home, alloc_heap());
    if (!platform_home(&home)) {
        buf_drop(&home);
        error_set(err, "$HOME is not defined");
        return status_failed;
    }
    st = host_write_user_trust(buf_str(&home), key, principals, count, err);
    buf_drop(&home);
    return st;
}

// --- The command ---------------------------------------------------------------------------------------------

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

STATUS static enum status host_cmd_installed(struct error *err) {
    struct buf root;
    struct buf sshd;
    buf_init(&root, alloc_heap());
    buf_init(&sshd, alloc_heap());
    enum status st = host_paths(&root, &sshd, err);
    struct buf names;
    buf_init(&names, alloc_heap());
    struct decl_strs logins = {0};
    if (st == status_ok) {
        struct buf dir;
        buf_init(&dir, alloc_heap());
        platform_path_join(&dir, buf_str(&root), STR("romaine-principals"));
        bool there = platform_file_exists(buf_str(&dir));
        buf_drop(&dir);
        if (there) {
            st = auth_os_require_host_admin(err);
            if (st == status_ok) {
                st = auth_installed_logins(buf_str(&root), &names, &logins, err);
            }
        }
    }
    if (st == status_ok) {
        struct buf out;
        buf_init(&out, alloc_heap());
        if (logins.len == 0) {
            buf_put(&out, STR("none"));
        } else {
            auth_join(&out, logins.items, logins.len, STR("\n"));
        }
        auth_println(buf_str(&out));
        buf_drop(&out);
    }
    decl_strs_drop(&logins);
    buf_drop(&names);
    buf_drop(&root);
    buf_drop(&sshd);
    return st;
}

STATUS static enum status host_cmd_remove(str user, struct error *err) {
    if (auth_os_require_host_admin(err) != status_ok) {
        return status_failed;
    }
    struct buf root;
    struct buf sshd;
    buf_init(&root, alloc_heap());
    buf_init(&sshd, alloc_heap());
    enum status st = host_paths(&root, &sshd, err);
    if (st == status_ok) {
        st = auth_remove_host_trust(buf_str(&root), user, host_apply_for_remove, &sshd, err);
    }
    buf_drop(&root);
    buf_drop(&sshd);
    return st;
}

enum status auth_cmd_ssh_host(const str *args, size_t count, struct error *err) {
    struct host_flags f = {0};
    size_t rest = 0;
    if (auth_flags(&host_command, args, count, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    if (f.installed) {
        if (f.user.len > 0 || f.principals.len > 0 || f.check || f.user_scope || f.remove || f.host.len > 0) {
            return host_usage(err);
        }
        return host_cmd_installed(err);
    }
    if (f.remove) {
        if (f.user.len == 0 || f.principals.len > 0 || f.check || f.user_scope || f.host.len > 0) {
            return host_usage(err);
        }
        return host_cmd_remove(f.user, err);
    }
    if (f.principals.len == 0 || f.user.len == 0 || (f.check && f.user_scope) || (f.host.len > 0 && f.user_scope)) {
        return host_usage(err);
    }
    str names[1] = {f.host};
    size_t name_count = f.host.len > 0 ? 1 : 0;
    struct buf raw;
    buf_init(&raw, alloc_heap());
    if (platform_file_read(f.principals, &raw, err) != status_ok) {
        buf_drop(&raw);
        return status_failed;
    }
    struct buf data;
    buf_init(&data, alloc_heap());
    auth_lossy_utf8(buf_str(&raw), &data);
    buf_drop(&raw);
    struct decl_strs lines = {0};
    enum status st = status_ok;
    if (f.check) {
        auth_principal_lines(buf_str(&data), &lines, alloc_heap());
        struct buf differences;
        buf_init(&differences, alloc_heap());
        st = host_trust_differences(f.user, lines.items, lines.len, names, name_count, &differences, err);
        if (st == status_ok) {
            auth_println(differences.len == 0 ? STR("current") : buf_str(&differences));
        }
        buf_drop(&differences);
    } else if (f.user_scope) {
        auth_fields(buf_str(&data), &lines, alloc_heap());
        st = host_install_user_trust(f.user, lines.items, lines.len, err);
    } else {
        auth_principal_lines(buf_str(&data), &lines, alloc_heap());
        st = host_install(f.user, lines.items, lines.len, names, name_count, err);
    }
    decl_strs_drop(&lines);
    buf_drop(&data);
    return st;
}
