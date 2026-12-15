// romaine-auth ssh (the Rust's client/ssh.rs): a fresh key traded for a short-lived certificate,
// and the system's OpenSSH client run with it, so known-host checks stay OpenSSH's. The key and its
// files are ix/ssh-world's, the code nas-admin's and phone's keys use (ORD-501).
#include <string.h>

#include <platform.h>
#include <ssh_world.h>

#include "auth_internal.h"

enum status auth_mkdir_temp(str prefix, struct buf *out, struct error *err) {
    struct buf dir;
    buf_init(&dir, alloc_heap());
    platform_temp_dir(&dir);
    struct buf name;
    buf_init(&name, alloc_heap());
    for (int i = 0; i < 10000; i++) {
        uint32_t r = 0;
        if (platform_random(&r, sizeof r, err) != status_ok) {
            buf_drop(&name);
            buf_drop(&dir);
            return status_failed;
        }
        buf_clear(&name);
        buf_format(&name, "%.*s%u", (int)prefix.len, prefix.ptr, (unsigned)r);
        buf_clear(out);
        platform_path_join(out, buf_str(&dir), buf_str(&name));
        if (platform_file_exists(buf_str(out))) {
            continue;
        }
        enum status st = platform_dir_create_all(buf_str(out), err);
        buf_drop(&name);
        buf_drop(&dir);
        return st;
    }
    error_set(err, "mkdirtemp %.*s%c%.*s*: too many tries", (int)dir.len, dir.ptr, platform_path_separator(),
              (int)prefix.len, prefix.ptr);
    buf_drop(&name);
    buf_drop(&dir);
    return status_failed;
}

bool auth_ssh_forwards_stdin(enum platform_std_kind kind, bool asked) {
    return asked || kind == platform_std_kind_terminal || kind == platform_std_kind_file;
}

void auth_ssh_argv(str key_path, str cert_path, str user, str target, bool tty, bool stdin_given, const str *args,
                   size_t count, struct buf *storage, struct decl_strs *argv, struct allocator *a) {
    static const str options[] = {
        STR("-o"), STR("IdentitiesOnly=yes"),           STR("-o"), STR("IdentityAgent=none"),
        STR("-o"), STR("PasswordAuthentication=no"),    STR("-o"), STR("KbdInteractiveAuthentication=no"),
        STR("-i"),
    };
    for (size_t i = 0; i < sizeof options / sizeof options[0]; i++) {
        *DECL_PUSH(*argv, a) = options[i];
    }
    *DECL_PUSH(*argv, a) = key_path;
    *DECL_PUSH(*argv, a) = STR("-o");
    buf_put(storage, STR("CertificateFile="));
    buf_put(storage, cert_path);
    *DECL_PUSH(*argv, a) = buf_str(storage);
    if (tty) {
        *DECL_PUSH(*argv, a) = STR("-t");
    } else if (count > 0) {
        // A remote command with no terminal asked for: none, as OpenSSH would choose itself.
        *DECL_PUSH(*argv, a) = STR("-T");
    }
    if (!stdin_given) {
        // No stdin for the remote command: ssh reads none, and the remote side sees its end at once.
        *DECL_PUSH(*argv, a) = STR("-n");
    }
    *DECL_PUSH(*argv, a) = STR("-l");
    *DECL_PUSH(*argv, a) = user;
    *DECL_PUSH(*argv, a) = target;
    for (size_t i = 0; i < count; i++) {
        *DECL_PUSH(*argv, a) = args[i];
    }
}

// OpenSSH's ssh, started through the outsider door with this program's terminal streams piped
// through (ORD-369), its failure as Go's. Handed no stdin, it writes to output (a file in the run's
// folder), passed on as it grows: Windows' OpenSSH 9.5.6.5 never exits after writing to a pipe
// (upstairspc, AUT-21 v0.1.31: its ssh.exe run alone printed and stayed, to a file it ended).
STATUS static enum status auth_ssh_openssh(str binary, const str *argv, size_t count, bool stdin_given, str output,
                                          struct error *err) {
    struct platform_spawn spawn = {
        .run = platform_run_outsider,
        .outsider = binary,
        .args = argv,
        .arg_count = count,
    };
    // romaine-auth ends as ssh did: its exit code, the remote command's or ssh's own 255.
    int code = 0;
    enum status st;
    if (stdin_given) {
        st = auth_outsider_run_code(&spawn, auth_cancel(), auth_output_attached, nullptr, &code, err);
    } else {
        struct platform_file written;
        if (platform_file_open(output, platform_open_private, &written, err) != status_ok) {
            return status_failed;
        }
        struct platform_file tail;
        if (platform_file_open(output, platform_open_read, &tail, err) != status_ok) {
            platform_file_close(&written);
            return status_failed;
        }
        spawn.log = &written;
        st = auth_outsider_run_tail(&spawn, auth_cancel(), tail, &code, err);
        platform_file_close(&tail);
        platform_file_close(&written);
    }
    if (st != status_ok && code > 0) {
        auth_attached_exit_code = code;
    }
    return st;
}


// --- A run's key folder ----------------------------------------------------------------------------
//
// Each run writes its fresh private key and certificate in a folder of its own in the temp folder,
// romaine-ssh-<expires>-<random>: the certificate's expiry (Unix seconds) in the name. The run
// removes it once ssh ends; one a run didn't (killed, or it crashed) is removed by a later run once
// its certificate has expired, so no private key outlives its use for long. A folder from before
// the expiry was named, romaine-ssh-<random>, counts as expired an hour after its certificate was
// written (no ssh certificate is issued for longer).
#define SSH_FOLDER_PREFIX "romaine-ssh-"
#define SSH_UNNAMED_LIFE_S 3600

// When the folder name (in dir) stops being needed: its certificate's expiry, or -1 when it can't
// be told.
static int64_t ssh_folder_expires(str dir, str name) {
    str rest = str_slice(name, sizeof SSH_FOLDER_PREFIX - 1, SIZE_MAX);
    size_t dash = str_find(rest, STR("-"));
    if (dash < rest.len && dash > 0) {
        int64_t at = 0;
        bool digits = true;
        for (size_t i = 0; i < dash && digits; i++) {
            digits = rest.ptr[i] >= '0' && rest.ptr[i] <= '9';
            at = at * 10 + (rest.ptr[i] - '0');
        }
        if (digits) {
            return at;
        }
        // Not a name this program gives: by when it was written, as an old name is.
    }
    struct buf cert;
    buf_init(&cert, alloc_heap());
    platform_path_join(&cert, dir, name);
    struct buf file;
    buf_init(&file, alloc_heap());
    platform_path_join(&file, buf_str(&cert), STR("identity-cert.pub"));
    int64_t written = 0;
    struct error err;
    if (platform_file_modified(buf_str(&file), &written, &err) != status_ok &&
        platform_file_modified(buf_str(&cert), &written, &err) != status_ok) {
        written = -1;
    }
    buf_drop(&file);
    buf_drop(&cert);
    return written < 0 ? -1 : written + SSH_UNNAMED_LIFE_S;
}

// Removes the run folders left in dir whose certificates have expired by now (Unix seconds).
void auth_ssh_sweep(str dir, int64_t now) {
    struct platform_buf_list names;
    platform_buf_list_init(&names, alloc_heap());
    struct error err;
    if (platform_dir_list(dir, &names, &err) == status_ok) {
        for (size_t i = 0; i < names.len; i++) {
            str name = buf_str(&names.items[i]);
            if (!str_starts_with(name, STR(SSH_FOLDER_PREFIX))) {
                continue;
            }
            int64_t expires = ssh_folder_expires(dir, name);
            if (expires < 0 || expires >= now) {
                continue;
            }
            struct buf path;
            buf_init(&path, alloc_heap());
            platform_path_join(&path, dir, name);
            (void)platform_dir_remove_all(buf_str(&path), &err);
            buf_drop(&path);
        }
    }
    platform_buf_list_drop(&names);
}
// Writes data to path, a file made here readable by this user alone.
STATUS static enum status ssh_write_private(str path, str data, struct error *err) {
    struct platform_file file;
    if (platform_file_open(path, platform_open_private, &file, err) != status_ok) {
        return status_failed;
    }
    struct authclient_error e;
    if (authclient_protect_file(path, &e) != status_ok) {
        platform_file_close(&file);
        return auth_from_client(&e, err);
    }
    enum status st = platform_file_write_all(file, data, err);
    platform_file_close(&file);
    return st;
}

// Go's SSH: target reached as user with the native client; tty asks OpenSSH for a terminal (-t).
STATUS static enum status ssh_run(str target, str user, bool tty, bool pipe_stdin, const str *args, size_t count,
                                  struct error *err) {
    if (target.len == 0 || target.ptr[0] == '-' || user.len == 0) {
        error_set(err, "SSH target and user are required");
        return status_failed;
    }
    struct ssh_world_key key;
    if (ssh_world_key_generate(&key, err) != status_ok) {
        return status_failed;
    }
    struct buf line;
    buf_init(&line, alloc_heap());
    ssh_world_key_public_line(&key, STR(""), &line);
    struct authclient_fields fields = {0};
    authclient_fields_set(&fields, STR("audience"), STR("ssh"));
    authclient_fields_set(&fields, STR("public_key"), auth_trim_space(buf_str(&line)));
    authclient_fields_set(&fields, STR("target"), target);
    authclient_fields_set(&fields, STR("user"), user);
    buf_drop(&line);
    struct authclient_credentials result;
    struct authclient_error e;
    enum status st = authclient_exchange(auth_cancel(), &fields, &result, &e);
    authclient_fields_drop(&fields);
    if (st != status_ok) {
        ssh_world_key_wipe(&key);
        return auth_from_client(&e, err);
    }
    struct buf dir;
    struct buf key_path;
    struct buf cert_path;
    struct buf pem;
    struct buf cert_text;
    struct buf storage;
    buf_init(&dir, alloc_heap());
    buf_init(&key_path, alloc_heap());
    buf_init(&cert_path, alloc_heap());
    buf_init(&pem, alloc_heap());
    buf_init(&cert_text, alloc_heap());
    buf_init(&storage, alloc_heap());
    struct decl_strs argv = {0};
    bool made = false;
    uint8_t cert_key[32];
    str after = STR("");
    enum auth_key_kind kind = auth_parse_authorized_key(buf_str(&result.certificate), cert_key, &after);
    st = status_failed;
    if (kind == auth_key_none) {
        error_set(err, "invalid SSH certificate response");
        goto done;
    }
    if (kind != auth_key_ed25519_cert || memcmp(cert_key, key.public_key, 32) != 0) {
        error_set(err, "SSH certificate is for a different key");
        goto done;
    }
    // Folders earlier runs left (killed, crashed) go once their certificates have expired; this
    // run's is named for its own.
    struct buf temp;
    buf_init(&temp, alloc_heap());
    platform_temp_dir(&temp);
    auth_ssh_sweep(buf_str(&temp), platform_unix_ms() / 1000);
    buf_drop(&temp);
    struct buf prefix;
    buf_init(&prefix, alloc_heap());
    buf_format(&prefix, SSH_FOLDER_PREFIX "%lld-", (long long)result.expires_at);
    enum status made_st = auth_mkdir_temp(buf_str(&prefix), &dir, err);
    buf_drop(&prefix);
    if (made_st != status_ok) {
        goto done;
    }
    made = true;
    if (authclient_protect_file(buf_str(&dir), &e) != status_ok) {
        (void)auth_from_client(&e, err);
        goto done;
    }
    uint8_t check_bytes[4];
    if (platform_random(check_bytes, sizeof check_bytes, err) != status_ok) {
        goto done;
    }
    uint32_t check = ((uint32_t)check_bytes[0] << 24) | ((uint32_t)check_bytes[1] << 16) |
                     ((uint32_t)check_bytes[2] << 8) | check_bytes[3];
    platform_path_join(&key_path, buf_str(&dir), STR("identity"));
    buf_put(&cert_path, buf_str(&key_path));
    buf_put(&cert_path, STR("-cert.pub"));
    ssh_world_key_private_file(&key, STR(""), check, &pem);
    buf_put(&cert_text, buf_str(&result.certificate));
    buf_put_byte(&cert_text, '\n');
    if (ssh_write_private(buf_str(&key_path), buf_str(&pem), err) != status_ok ||
        ssh_write_private(buf_str(&cert_path), buf_str(&cert_text), err) != status_ok) {
        goto done;
    }
    struct buf binary;
    buf_init(&binary, alloc_heap());
    if (auth_os_windows()) {
        struct buf root;
        buf_init(&root, alloc_heap());
        (void)platform_env(platform_env_systemroot, &root);
        buf_put(&root, STR("\\System32\\OpenSSH"));
        platform_path_join(&binary, buf_str(&root), STR("ssh.exe"));
        buf_drop(&root);
    } else {
        buf_put(&binary, STR("/usr/bin/ssh"));
    }
    // This program's stdin goes to the remote command when it is a terminal or a file
    // (`romaine-auth ssh host cmd < file`), or a pipe when asked (-stdin). A pipe the starter left
    // open and never writes to (a scheduled task, an agent's tool) would otherwise hold ssh open after
    // the remote command ended: Windows' OpenSSH waits for its stdin's end (v0.1.30 on upstairspc).
    bool stdin_given = auth_ssh_forwards_stdin(platform_std_kind_of(platform_std_in), pipe_stdin);
    auth_ssh_argv(buf_str(&key_path), buf_str(&cert_path), user, target, tty, stdin_given, args, count, &storage,
                  &argv, alloc_heap());
    struct error run_err;
    struct buf output;
    buf_init(&output, alloc_heap());
    platform_path_join(&output, buf_str(&dir), STR("output"));
    st = auth_ssh_openssh(buf_str(&binary), argv.items, argv.len, stdin_given, buf_str(&output), &run_err);
    buf_drop(&output);
    buf_drop(&binary);
    if (st != status_ok) {
        error_set(err, "SSH: %s", run_err.text);
    }
done:
    ssh_world_key_wipe(&key);
    if (pem.len > 0) {
        memset(pem.ptr, 0, pem.len);
    }
    if (made) {
        struct error ignored;
        (void)platform_dir_remove_all(buf_str(&dir), &ignored);
    }
    decl_strs_drop(&argv);
    buf_drop(&dir);
    buf_drop(&key_path);
    buf_drop(&cert_path);
    buf_drop(&pem);
    buf_drop(&cert_text);
    buf_drop(&storage);
    authclient_credentials_drop(&result);
    return st;
}

struct ssh_flags {
    str user;
    bool tty;
    bool pipe_stdin;
};

static const struct decl_arg ssh_args[] = {
    AUTH_FLAG_STR("user", "destination OS login", struct ssh_flags, user),
    AUTH_FLAG_BOOL("t", "request a terminal, for an interactive remote command", struct ssh_flags, tty),
    AUTH_FLAG_BOOL("stdin", "hand a piped stdin to the remote command (a terminal or a file always is)",
                   struct ssh_flags, pipe_stdin),
};
static const struct decl_command ssh_command = AUTH_COMMAND("ssh", ssh_args);

enum status auth_cmd_ssh(const str *args, size_t count, struct error *err) {
    struct ssh_flags f = {0};
    size_t rest = 0;
    if (auth_flags(&ssh_command, args, count, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    if (count - rest < 1 || f.user.len == 0) {
        error_set(err, "ssh [-t] [-stdin] --user USER HOST [COMMAND...]");
        return status_failed;
    }
    return ssh_run(args[rest], f.user, f.tty, f.pipe_stdin, &args[rest + 1], count - rest - 1, err);
}
