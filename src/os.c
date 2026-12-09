// house: os
// What romaine-auth asks of the system itself (the Rust's exec.rs look_path, ssh_system.rs and
// pc_cert.rs's store): a program found on PATH as Go's exec.LookPath finds it, the PC sign-in
// certificate in the user's certificate store, an elevated administrator or root, a host file's
// SYSTEM-and-Administrators DACL, sshd restarted through the service manager, and a file's kind
// without following a link. Failures are worded as Go's syscall errors are.
#include <string.h>

#include <platform.h>

#include "auth_internal.h"

#ifdef _WIN32
#include <windows.h>

#include <aclapi.h>
#include <knownfolders.h>
#include <sddl.h>
#include <shlobj.h>
#include <wincrypt.h>
#else
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

bool auth_os_windows(void) {
#ifdef _WIN32
    return true;
#else
    return false;
#endif
}

#ifdef _WIN32

// UTF-8 to zero-ended UTF-16, freed with os_wide_drop.
static wchar_t *os_wide(str s) {
    int n = s.len == 0 ? 0 : MultiByteToWideChar(CP_UTF8, 0, s.ptr, (int)s.len, nullptr, 0);
    wchar_t *w = ALLOC(alloc_heap(), wchar_t, (size_t)n + 1);
    if (n > 0) {
        (void)MultiByteToWideChar(CP_UTF8, 0, s.ptr, (int)s.len, w, n);
    }
    w[n] = 0;
    return w;
}

static void os_wide_drop(wchar_t *w) {
    ALLOC_DROP(alloc_heap(), w, wcslen(w) + 1);
}

// Zero-ended UTF-16 as UTF-8, appended to out.
static void os_narrow(const wchar_t *w, struct buf *out) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) {
        return;
    }
    char *s = ALLOC(alloc_heap(), char, (size_t)n);
    (void)WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, nullptr, nullptr);
    buf_put(out, (str){s, (size_t)n - 1});
    ALLOC_DROP(alloc_heap(), s, (size_t)n);
}

// Go's syscall.Errno text: the system's message, its line ending trimmed.
static void os_errno_text(DWORD code, struct buf *out) {
    wchar_t text[512];
    DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, text,
                             sizeof text / sizeof text[0], nullptr);
    if (n == 0) {
        buf_format(out, "winapi error #%lu", (unsigned long)code);
        return;
    }
    while (n > 0 && (text[n - 1] == L'\n' || text[n - 1] == L'\r')) {
        n--;
    }
    text[n] = 0;
    os_narrow(text, out);
}

STATUS static enum status os_fail(struct error *err, const char *what, DWORD code) {
    struct buf text;
    buf_init(&text, alloc_heap());
    os_errno_text(code, &text);
    if (what == nullptr) {
        error_set(err, "%.*s", (int)text.len, text.ptr);
    } else {
        error_set(err, "%s: %.*s", what, (int)text.len, text.ptr);
    }
    buf_drop(&text);
    return status_failed;
}

static DWORD os_attributes(str path) {
    wchar_t *w = os_wide(path);
    DWORD a = GetFileAttributesW(w);
    os_wide_drop(w);
    return a;
}

static bool os_is_file(str path) {
    DWORD a = os_attributes(path);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool auth_os_is_real_dir(str path) {
    DWORD a = os_attributes(path);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (a & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool auth_os_lstat_regular(str path, bool *exists) {
    DWORD a = os_attributes(path);
    *exists = a != INVALID_FILE_ATTRIBUTES;
    return *exists && (a & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
}

// --- exec.LookPath ----------------------------------------------------------------------------------

// The extensions Go tries when PATHEXT is unset: the system's defaults. platform's fixed list of
// variables has no PATHEXT, so these are always the ones (ORD-369).
static const str os_exts[] = {STR(".com"), STR(".exe"), STR(".bat"), STR(".cmd")};

static bool os_find_executable(str path, struct buf *out) {
    struct buf lower;
    buf_init(&lower, alloc_heap());
    auth_to_lower(&lower, path);
    bool has_ext = false;
    for (size_t i = 0; i < sizeof os_exts / sizeof os_exts[0]; i++) {
        has_ext = has_ext || str_ends_with(buf_str(&lower), os_exts[i]);
    }
    buf_drop(&lower);
    if (has_ext && os_is_file(path)) {
        buf_put(out, path);
        return true;
    }
    for (size_t i = 0; i < sizeof os_exts / sizeof os_exts[0]; i++) {
        struct buf p;
        buf_init(&p, alloc_heap());
        buf_put(&p, path);
        buf_put(&p, os_exts[i]);
        bool found = os_is_file(buf_str(&p));
        if (found) {
            buf_put(out, buf_str(&p));
        }
        buf_drop(&p);
        if (found) {
            return true;
        }
    }
    return false;
}

static bool os_has_separator(str name) {
    for (size_t i = 0; i < name.len; i++) {
        if (name.ptr[i] == '\\' || name.ptr[i] == '/' || name.ptr[i] == ':') {
            return true;
        }
    }
    return false;
}

static bool os_absolute(str dir) {
    return (dir.len >= 3 && dir.ptr[1] == ':' && (dir.ptr[2] == '\\' || dir.ptr[2] == '/')) ||
           (dir.len >= 2 && (dir.ptr[0] == '\\' || dir.ptr[0] == '/') && (dir.ptr[1] == '\\' || dir.ptr[1] == '/'));
}

#define OS_PATH_SEPARATOR ';'
#define OS_NOT_FOUND "executable file not found in %%PATH%%"
#define OS_MISSING "The system cannot find the file specified."

#else

static bool os_find_executable(str path, struct buf *out) {
    struct buf z;
    buf_init(&z, alloc_heap());
    buf_put(&z, path);
    buf_put_byte(&z, 0);
    struct stat st;
    bool found = stat(z.ptr, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0111) != 0;
    buf_drop(&z);
    if (found) {
        buf_put(out, path);
    }
    return found;
}

static bool os_has_separator(str name) {
    return str_find(name, STR("/")) < name.len;
}

static bool os_absolute(str dir) {
    return dir.len > 0 && dir.ptr[0] == '/';
}

#define OS_PATH_SEPARATOR ':'
#define OS_NOT_FOUND "executable file not found in $PATH"
#define OS_MISSING "no such file or directory"

#endif

enum status auth_os_look_path(str name, struct buf *out, struct error *err) {
    struct buf quoted;
    buf_init(&quoted, alloc_heap());
    auth_go_quote(&quoted, name);
    if (os_has_separator(name)) {
        bool found = os_find_executable(name, out);
        if (!found) {
            error_set(err, "exec: %.*s: " OS_MISSING, (int)quoted.len, quoted.ptr);
        }
        buf_drop(&quoted);
        return found ? status_ok : status_failed;
    }
    struct buf path;
    buf_init(&path, alloc_heap());
    (void)platform_env(platform_env_path, &path);
    str rest = buf_str(&path);
    bool found = false;
    while (!found) {
        size_t at = 0;
        while (at < rest.len && rest.ptr[at] != OS_PATH_SEPARATOR) {
            at++;
        }
        str dir = str_slice(rest, 0, at);
        if (dir.len > 0 && os_absolute(dir)) {
            struct buf candidate;
            buf_init(&candidate, alloc_heap());
            platform_path_join(&candidate, dir, name);
            found = os_find_executable(buf_str(&candidate), out);
            buf_drop(&candidate);
        }
        if (at == rest.len) {
            break;
        }
        rest = str_slice(rest, at + 1, rest.len - at - 1);
    }
    buf_drop(&path);
    if (!found) {
        error_set(err, "exec: %.*s: " OS_NOT_FOUND, (int)quoted.len, quoted.ptr);
    }
    buf_drop(&quoted);
    return found ? status_ok : status_failed;
}

#ifdef _WIN32

// --- The PC sign-in certificate ------------------------------------------------------------------------

static bool os_has_key_prov_info(PCCERT_CONTEXT c) {
    DWORD size = 0;
    return CertGetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &size) != 0 && size > 0;
}

// The certificate made, linked to the TPM key, named, and added to store.
STATUS static enum status os_add_pc_cert(HCERTSTORE store, str der, struct error *err) {
    PCCERT_CONTEXT ctx =
        CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, (const BYTE *)der.ptr, (DWORD)der.len);
    if (ctx == nullptr) {
        return os_fail(err, "reading the PC sign-in certificate", GetLastError());
    }
    enum status st = status_ok;
    wchar_t *container = os_wide(STR(AUTHCLIENT_PLATFORM_KEY_NAME));
    wchar_t *provider = os_wide(STR(AUTHCLIENT_PLATFORM_CRYPTO_PROVIDER));
    CRYPT_KEY_PROV_INFO info = {
        .pwszContainerName = container,
        .pwszProvName = provider,
    };
    if (!CertSetCertificateContextProperty(ctx, CERT_KEY_PROV_INFO_PROP_ID, 0, &info)) {
        st = os_fail(err, "linking the certificate to the TPM key", GetLastError());
    }
    wchar_t *friendly = os_wide(STR(AUTH_PC_CERT_NAME));
    CRYPT_DATA_BLOB blob = {
        .cbData = (DWORD)((wcslen(friendly) + 1) * sizeof(wchar_t)),
        .pbData = (BYTE *)friendly,
    };
    if (st == status_ok && !CertSetCertificateContextProperty(ctx, CERT_FRIENDLY_NAME_PROP_ID, 0, &blob)) {
        st = os_fail(err, "naming the certificate", GetLastError());
    }
    if (st == status_ok && !CertAddCertificateContextToStore(store, ctx, CERT_STORE_ADD_REPLACE_EXISTING, nullptr)) {
        st = os_fail(err, "adding the PC sign-in certificate", GetLastError());
    }
    os_wide_drop(friendly);
    os_wide_drop(provider);
    os_wide_drop(container);
    CertFreeCertificateContext(ctx);
    return st;
}

enum status auth_os_install_pc_cert(struct buf *state, struct error *err) {
    struct authclient_fields jwk = {0};
    struct authclient_error e;
    if (authclient_public_jwk(&jwk, &e) != status_ok) {
        authclient_fields_drop(&jwk);
        return auth_from_client(&e, err);
    }
    struct auth_p256 pub;
    enum status st = auth_jwk_public_key(&jwk, &pub, err);
    authclient_fields_drop(&jwk);
    if (st != status_ok) {
        return status_failed;
    }
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"MY");
    if (store == nullptr) {
        return os_fail(err, "opening the personal certificate store", GetLastError());
    }
    int64_t now = platform_unix_ms() / 1000;
    bool current = false;
    PCCERT_CONTEXT stale[64];
    size_t stale_count = 0;
    PCCERT_CONTEXT c = nullptr;
    while ((c = CertEnumCertificatesInStore(store, c)) != nullptr) {
        struct auth_installed cert;
        if (!auth_read_certificate((str){(const char *)c->pbCertEncoded, c->cbCertEncoded}, &cert)) {
            continue;
        }
        bool ours = str_eq(buf_str(&cert.common_name), STR(AUTH_PC_CERT_NAME));
        bool fresh = ours && !current && auth_pc_cert_current(&cert, &pub, now) && os_has_key_prov_info(c);
        auth_installed_drop(&cert);
        if (!ours) {
            continue;
        }
        if (fresh) {
            current = true;
            continue;
        }
        if (stale_count < sizeof stale / sizeof stale[0]) {
            stale[stale_count++] = CertDuplicateCertificateContext(c);
        }
    }
    for (size_t i = 0; i < stale_count && st == status_ok; i++) {
        // CertDeleteCertificateFromStore frees the context, failing or not.
        if (!CertDeleteCertificateFromStore(stale[i])) {
            st = os_fail(err, "removing an old PC sign-in certificate", GetLastError());
            for (size_t k = i + 1; k < stale_count; k++) {
                CertFreeCertificateContext(stale[k]);
            }
        }
    }
    if (st == status_ok && current) {
        buf_put(state, STR("current"));
    } else if (st == status_ok) {
        struct authclient_key *key = nullptr;
        if (authclient_open_key(false, &key, &e) != status_ok) {
            st = auth_from_client(&e, err);
        } else {
            struct buf der;
            buf_init(&der, alloc_heap());
            struct error why;
            st = auth_new_pc_cert(key, &pub, now, &der, &why);
            authclient_key_close(key);
            if (st != status_ok) {
                error_set(err, "making the PC sign-in certificate: %s", why.text);
            } else {
                st = os_add_pc_cert(store, buf_str(&der), err);
            }
            buf_drop(&der);
            if (st == status_ok) {
                buf_put(state, STR("installed"));
            }
        }
    }
    CertCloseStore(store, 0);
    return st;
}

// --- SSH host setup ----------------------------------------------------------------------------------------

enum status auth_os_require_host_admin(struct error *err) {
    HANDLE token = nullptr;
    bool elevated = false;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        TOKEN_ELEVATION e = {0};
        DWORD n = 0;
        elevated = GetTokenInformation(token, TokenElevation, &e, sizeof e, &n) && e.TokenIsElevated != 0;
        CloseHandle(token);
    }
    if (!elevated) {
        error_set(err, "SSH host setup requires an elevated administrator");
        return status_failed;
    }
    return status_ok;
}

enum status auth_os_protect_host_path(str path, bool directory, struct error *err) {
    const wchar_t *sddl = directory ? L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" : L"D:P(A;;FA;;;SY)(A;;FA;;;BA)";
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) {
        return os_fail(err, nullptr, GetLastError());
    }
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL acl = nullptr;
    if (!GetSecurityDescriptorDacl(sd, &present, &acl, &defaulted)) {
        DWORD code = GetLastError();
        LocalFree(sd);
        return os_fail(err, nullptr, code);
    }
    wchar_t *w = os_wide(path);
    DWORD rc = SetNamedSecurityInfoW(w, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                     nullptr, nullptr, acl, nullptr);
    os_wide_drop(w);
    LocalFree(sd);
    if (rc != ERROR_SUCCESS) {
        return os_fail(err, nullptr, rc);
    }
    return status_ok;
}

enum status auth_os_chmod(str path, uint32_t mode, struct error *err) {
    (void)path;
    (void)mode;
    (void)err;
    return status_ok;
}

enum status auth_os_program_data(struct buf *out, struct error *err) {
    (void)err;
    PWSTR folder = nullptr;
    if (SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, nullptr, &folder) == S_OK) {
        os_narrow(folder, out);
    }
    CoTaskMemFree(folder);
    return status_ok;
}

// Go's reloadSSH on Windows: sshd stopped and started again through the service manager, within 15
// seconds of its stop.
STATUS static enum status os_restart_sshd(SC_HANDLE s, struct netclient_cancel *cancel, struct error *err) {
    SERVICE_STATUS status = {0};
    if (!QueryServiceStatus(s, &status)) {
        return os_fail(err, nullptr, GetLastError());
    }
    if (status.dwCurrentState == SERVICE_RUNNING && !ControlService(s, SERVICE_CONTROL_STOP, &status)) {
        return os_fail(err, nullptr, GetLastError());
    }
    uint64_t deadline = platform_timer_ms() + 15'000;
    while (platform_timer_ms() < deadline) {
        SERVICE_STATUS state = {0};
        if (!QueryServiceStatus(s, &state)) {
            return os_fail(err, nullptr, GetLastError());
        }
        if (state.dwCurrentState == SERVICE_STOPPED) {
            if (!StartServiceW(s, 0, nullptr)) {
                return os_fail(err, nullptr, GetLastError());
            }
            return status_ok;
        }
        enum netclient_ended why = netclient_cancel_sleep(cancel, 100);
        if (why != netclient_ended_not) {
            str text = netclient_ended_text(why);
            error_set(err, "%.*s", (int)text.len, text.ptr);
            return status_failed;
        }
    }
    error_set(err, "sshd did not stop for configuration reload");
    return status_failed;
}

enum status auth_os_reload_sshd(struct netclient_cancel *cancel, bool *systemd, struct error *err) {
    *systemd = false;
    SC_HANDLE m = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (m == nullptr) {
        return os_fail(err, nullptr, GetLastError());
    }
    SC_HANDLE s = OpenServiceW(m, L"sshd", SERVICE_ALL_ACCESS);
    if (s == nullptr) {
        DWORD code = GetLastError();
        CloseServiceHandle(m);
        return os_fail(err, nullptr, code);
    }
    enum status st = os_restart_sshd(s, cancel, err);
    CloseServiceHandle(s);
    CloseServiceHandle(m);
    return st;
}

#else

// Go's syscall.Errno text for the errors these calls meet, as Go's own table words them.
static const char *os_errno_text(int code) {
    switch (code) {
    case EPERM:
        return "operation not permitted";
    case ENOENT:
        return "no such file or directory";
    case EACCES:
        return "permission denied";
    case EROFS:
        return "read-only file system";
    case ENOTDIR:
        return "not a directory";
    case ELOOP:
        return "too many levels of symbolic links";
    case ENAMETOOLONG:
        return "file name too long";
    case EIO:
        return "input/output error";
    default:
        return "errno";
    }
}

static bool os_lstat(str path, struct stat *st) {
    struct buf z;
    buf_init(&z, alloc_heap());
    buf_put(&z, path);
    buf_put_byte(&z, 0);
    bool ok = lstat(z.ptr, st) == 0;
    buf_drop(&z);
    return ok;
}

bool auth_os_is_real_dir(str path) {
    struct stat st;
    return os_lstat(path, &st) && S_ISDIR(st.st_mode);
}

bool auth_os_lstat_regular(str path, bool *exists) {
    struct stat st;
    *exists = os_lstat(path, &st);
    return *exists && S_ISREG(st.st_mode);
}

enum status auth_os_install_pc_cert(struct buf *state, struct error *err) {
    (void)state;
    error_set(err, "pc-cert runs on Windows only");
    return status_failed;
}

enum status auth_os_require_host_admin(struct error *err) {
    if (geteuid() != 0) {
        error_set(err, "SSH host setup requires root");
        return status_failed;
    }
    return status_ok;
}

enum status auth_os_chmod(str path, uint32_t mode, struct error *err) {
    struct buf z;
    buf_init(&z, alloc_heap());
    buf_put(&z, path);
    buf_put_byte(&z, 0);
    int rc = chmod(z.ptr, (mode_t)mode);
    int code = errno;
    buf_drop(&z);
    if (rc != 0) {
        error_set(err, "chmod %.*s: %s", (int)path.len, path.ptr, os_errno_text(code));
        return status_failed;
    }
    return status_ok;
}

enum status auth_os_protect_host_path(str path, bool directory, struct error *err) {
    return auth_os_chmod(path, directory ? 0755 : 0644, err);
}

enum status auth_os_program_data(struct buf *out, struct error *err) {
    (void)out;
    (void)err;
    return status_ok;
}

enum status auth_os_reload_sshd(struct netclient_cancel *cancel, bool *systemd, struct error *err) {
    (void)cancel;
    (void)err;
    // Linux reloads through systemd (auth_systemctl_reload); macOS socket activation starts a new
    // sshd with the current config for each connection.
#ifdef __linux__
    *systemd = true;
#else
    *systemd = false;
#endif
    return status_ok;
}

#endif
