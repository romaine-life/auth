// The programs outside the world romaine-auth runs (the Rust's exec.rs): ssh, az, tailscale, sshd
// and systemctl. Each is started at its own site, named in c-checker's list (kb
// c-world-outside-doors), which builds the spawn and hands it here to run under the command's
// context: killed once that ends, as Go's exec.CommandContext kills it, and its failure in Go's
// words.
#include <stdatomic.h>

#include <platform.h>

#include "auth_internal.h"

// Ends the program once its cancel ends, unless it has exited first.
struct outside_watch {
    struct netclient_cancel *cancel;
    struct platform_job job;
    atomic_bool exited;
};

static void outside_watch_run(void *arg) {
    struct outside_watch *w = arg;
    (void)netclient_cancel_wait(w->cancel);
    if (!atomic_load(&w->exited)) {
        platform_job_kill(w->job);
    }
}

// Hands this program's stdin to the child's until stdin ends, then closes and frees the child's.
// Unix can't end a blocked read of stdin, so the thread is let go rather than joined. Only for the
// process's own stdin, which platform_tty_cancel_stdin_read ends: a stdin the command's starter
// handed it (kb c-world-shell-children-and-move) can't be ended, so a thread reading it would
// outlive the run and the stream with it; the child gets none then, as a pane's view is a pane's
// program's and not a stream's (platform/streams.h).
static void outside_forward_stdin(void *arg) {
    struct platform_child_input *input = arg;
    char chunk[4096];
    for (;;) {
        size_t got = 0;
        struct error err;
        if (platform_tty_read_stdin(chunk, sizeof chunk, &got, &err) != status_ok || got == 0) {
            break;
        }
        platform_child_input_write(input, (str){chunk, got});
    }
    platform_child_input_free(input);
}

// How long the run waits, once the program has exited, for its output to end: what it wrote last is
// still kept, and a process it left behind holding the output (a grandchild with the inherited pipe)
// is then ended with its job rather than holding the run open.
#define OUTSIDE_DRAIN_MS 2000

// How often a run whose program writes to a file (auth_outsider_run_tail) passes on what is new.
#define OUTSIDE_TAIL_MS 50

// What the file has past where it was last read, onto this program's stdout.
static void outside_tail_pump(struct platform_file tail) {
    char bytes[8192];
    size_t got = 0;
    struct error err;
    while (platform_file_read_some(tail, bytes, sizeof bytes, &got, &err) == status_ok && got > 0) {
        (void)platform_stdout_write((str){bytes, got}, &err);
    }
}

STATUS static enum status outside_run(const struct platform_spawn *spawn, struct netclient_cancel *cancel,
                                      enum auth_output where, struct buf *captured, const struct platform_file *tail,
                                      int *code, struct error *err);

enum status auth_outsider_run(const struct platform_spawn *spawn, struct netclient_cancel *cancel,
                              enum auth_output where, struct buf *captured, struct error *err) {
    int code = 0;
    return outside_run(spawn, cancel, where, captured, nullptr, &code, err);
}

enum status auth_outsider_run_code(const struct platform_spawn *spawn, struct netclient_cancel *cancel,
                                   enum auth_output where, struct buf *captured, int *code, struct error *err) {
    return outside_run(spawn, cancel, where, captured, nullptr, code, err);
}

enum status auth_outsider_run_tail(const struct platform_spawn *spawn, struct netclient_cancel *cancel,
                                   struct platform_file tail, int *code, struct error *err) {
    return outside_run(spawn, cancel, auth_output_stdout, nullptr, &tail, code, err);
}

static enum status outside_run(const struct platform_spawn *spawn, struct netclient_cancel *cancel,
                               enum auth_output where, struct buf *captured, const struct platform_file *tail,
                               int *code, struct error *err) {
    *code = -1;
    if (auth_ended(cancel, err)) {
        return status_failed;
    }
    struct platform_queue *q = platform_queue_new(alloc_heap(), sizeof(struct platform_input));
    struct platform_started started = {0};
    if (platform_process_start(1, spawn, q, &started, err) != status_ok) {
        platform_queue_unref(q);
        return status_failed;
    }
    bool input_given = false;
    if (started.input != nullptr) {
        if (where == auth_output_attached && platform_stdio_handed(platform_std_in) == nullptr) {
            struct platform_thread *t = nullptr;
            if (platform_thread_start(outside_forward_stdin, started.input, 0, "auth-stdin", &t, err) == status_ok) {
                platform_thread_detach(t);
                input_given = true;
            }
        }
        if (!input_given) {
            platform_child_input_close(started.input);
        }
    }
    struct outside_watch *watch = ALLOC(alloc_heap(), struct outside_watch, 1);
    watch->cancel = netclient_cancel_child(cancel);
    watch->job = started.job;
    atomic_init(&watch->exited, false);
    struct platform_thread *watcher = nullptr;
    struct error terr;
    bool watching = platform_thread_start(outside_watch_run, watch, 0, "auth-watch", &watcher, &terr) == status_ok;
    struct platform_exit_status exit = {platform_exit_code, 0};
    // A program writing to a file (tail) has no output to end: it is passed on as it grows.
    bool ended = tail != nullptr;
    bool exited = false;
    bool cleared = false;
    while (!(ended && exited)) {
        struct platform_input in;
        if (tail != nullptr) {
            outside_tail_pump(*tail);
            enum platform_recv got = platform_queue_recv_ms(q, &in, OUTSIDE_TAIL_MS);
            if (got == platform_recv_timeout) {
                continue;
            }
            if (got != platform_recv_got) {
                break;
            }
        } else if (exited && !cleared) {
            // Exited: what is still coming, for a little while (OUTSIDE_DRAIN_MS). Past that, whatever
            // it left in its job holding the output is ended, and the output with it.
            enum platform_recv got = platform_queue_recv_ms(q, &in, OUTSIDE_DRAIN_MS);
            if (got == platform_recv_timeout) {
                platform_job_kill(started.job);
                cleared = true;
                continue;
            }
            if (got != platform_recv_got) {
                break;
            }
        } else if (!platform_queue_recv(q, &in)) {
            break;
        }
        if (in.kind == platform_input_job_output) {
            const struct platform_bytes *b = platform_input_bytes(&in);
            if (b->len > 0) {
                str bytes = {(const char *)b->ptr, b->len};
                struct error werr;
                switch (where) {
                case auth_output_captured:
                    buf_put(captured, bytes);
                    break;
                case auth_output_stderr:
                    (void)platform_stderr_write(bytes, &werr);
                    break;
                case auth_output_stdout:
                case auth_output_attached:
                    (void)platform_stdout_write(bytes, &werr);
                    break;
                }
            }
            ended = ended || b->end;
        } else if (in.kind == platform_input_exited && platform_input_exited_pid(&in) == started.pid) {
            exit = platform_input_exit_status(&in);
            exited = true;
        }
        platform_input_free(&in);
    }
    if (tail != nullptr) {
        outside_tail_pump(*tail);
    }
    atomic_store(&watch->exited, true);
    netclient_cancel_cancel(watch->cancel);
    if (watching) {
        platform_thread_join(watcher);
    }
    netclient_cancel_unref(watch->cancel);
    ALLOC_DROP(alloc_heap(), watch, 1);
    if (input_given) {
        platform_tty_cancel_stdin_read();
    } else if (started.input != nullptr) {
        platform_child_input_free(started.input);
    }
    platform_queue_unref(q);
    switch (exit.kind) {
    case platform_exit_code:
        *code = exited ? (int)exit.code : -1;
        if (exit.code != 0) {
            error_set(err, "exit status %d", (int)exit.code);
            return status_failed;
        }
        return status_ok;
    case platform_exit_signal: {
        str name = platform_signal_name(exit.code);
        error_set(err, "signal: %.*s", (int)name.len, name.ptr);
        return status_failed;
    }
    }
    return status_ok;
}
