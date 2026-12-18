// What romaine-auth asks of the system itself, through ix/platform: a program found on PATH as Go's
// exec.LookPath finds it (platform_program_on_path), failing in Go's words, and whether this is
// Windows. This host's SSH trust and the PC sign-in certificate are ix/auth-client's calls now
// (AUT-21).
#include <platform.h>

#include "auth_internal.h"

bool auth_os_windows(void) {
#ifdef _WIN32
    return true;
#else
    return false;
#endif
}

#ifdef _WIN32
#define OS_NOT_FOUND "executable file not found in %%PATH%%"
#define OS_MISSING "The system cannot find the file specified."
#else
#define OS_NOT_FOUND "executable file not found in $PATH"
#define OS_MISSING "no such file or directory"
#endif

enum status auth_os_look_path(str name, struct buf *out, struct error *err) {
    enum platform_on_path found = platform_program_on_path(name, out);
    if (found == platform_on_path_found) {
        return status_ok;
    }
    struct buf quoted;
    buf_init(&quoted, alloc_heap());
    auth_go_quote(&quoted, name);
    if (found == platform_on_path_missing) {
        error_set(err, "exec: %.*s: " OS_MISSING, (int)quoted.len, quoted.ptr);
    } else {
        error_set(err, "exec: %.*s: " OS_NOT_FOUND, (int)quoted.len, quoted.ptr);
    }
    buf_drop(&quoted);
    return status_failed;
}
