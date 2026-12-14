// house: os
// What romaine-auth asks of the system itself: a program found on PATH as Go's exec.LookPath finds
// it, and whether this is Windows. This host's SSH trust and the PC sign-in certificate are
// ix/auth-client's calls now (AUT-21).
#include <string.h>

#include <platform.h>

#include "auth_internal.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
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
