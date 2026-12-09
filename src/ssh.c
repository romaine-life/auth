// romaine-auth ssh (the Rust's client/ssh.rs): a fresh key traded for a short-lived certificate,
// and the system's OpenSSH client run with it, so known-host checks stay OpenSSH's.
#include <string.h>

#include <monocypher-ed25519.h>
#include <platform.h>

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

void auth_ssh_argv(str key_path, str cert_path, str user, str target, bool tty, const str *args, size_t count,
                   struct buf *storage, struct decl_strs *argv, struct allocator *a) {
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
    }
    *DECL_PUSH(*argv, a) = STR("-l");
    *DECL_PUSH(*argv, a) = user;
    *DECL_PUSH(*argv, a) = target;
    for (size_t i = 0; i < count; i++) {
        *DECL_PUSH(*argv, a) = args[i];
    }
}

// OpenSSH's ssh, started through the outsider door with this program's terminal streams piped
// through (ORD-369), its failure as Go's.
STATUS static enum status auth_ssh_openssh(str binary, const str *argv, size_t count, struct error *err) {
    struct platform_spawn spawn = {
        .run = platform_run_outsider,
        .outsider = binary,
        .args = argv,
        .arg_count = count,
    };
    return auth_outsider_run(&spawn, auth_cancel(), auth_output_attached, nullptr, err);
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
STATUS static enum status ssh_run(str target, str user, bool tty, const str *args, size_t count, struct error *err) {
    if (target.len == 0 || target.ptr[0] == '-' || user.len == 0) {
        error_set(err, "SSH target and user are required");
        return status_failed;
    }
    uint8_t seed[32];
    if (platform_random(seed, sizeof seed, err) != status_ok) {
        return status_failed;
    }
    uint8_t seed_copy[32];
    memcpy(seed_copy, seed, sizeof seed);
    uint8_t secret[64];
    uint8_t public_key[32];
    crypto_ed25519_key_pair(secret, public_key, seed_copy); // wipes the copy
    crypto_wipe(secret, sizeof secret);
    struct buf line;
    buf_init(&line, alloc_heap());
    auth_authorized_key_line(&line, public_key);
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
        crypto_wipe(seed, sizeof seed);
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
    if (kind != auth_key_ed25519_cert || memcmp(cert_key, public_key, 32) != 0) {
        error_set(err, "SSH certificate is for a different key");
        goto done;
    }
    if (auth_mkdir_temp(STR("romaine-ssh-"), &dir, err) != status_ok) {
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
    auth_private_key_pem(&pem, seed, public_key, check);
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
    auth_ssh_argv(buf_str(&key_path), buf_str(&cert_path), user, target, tty, args, count, &storage, &argv,
                  alloc_heap());
    struct error run_err;
    st = auth_ssh_openssh(buf_str(&binary), argv.items, argv.len, &run_err);
    buf_drop(&binary);
    if (st != status_ok) {
        error_set(err, "SSH: %s", run_err.text);
    }
done:
    crypto_wipe(seed, sizeof seed);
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
};

static const struct decl_arg ssh_args[] = {
    AUTH_FLAG_STR("user", "destination OS login", struct ssh_flags, user),
    AUTH_FLAG_BOOL("t", "request a terminal, for an interactive remote command", struct ssh_flags, tty),
};
static const struct decl_command ssh_command = AUTH_COMMAND("ssh", ssh_args);

enum status auth_cmd_ssh(const str *args, size_t count, struct error *err) {
    struct ssh_flags f = {0};
    size_t rest = 0;
    if (auth_flags(&ssh_command, args, count, &f, &rest, err) != status_ok) {
        return status_failed;
    }
    if (count - rest < 1 || f.user.len == 0) {
        error_set(err, "ssh [-t] --user USER HOST [COMMAND...]");
        return status_failed;
    }
    return ssh_run(args[rest], f.user, f.tty, &args[rest + 1], count - rest - 1, err);
}
