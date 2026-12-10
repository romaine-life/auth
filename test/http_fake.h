// homesvc's test/http_fake.h (ix/homesvc), for tailscaled's LocalAPI on its socket.
// A fake HTTP server for a test: on a loopback port or a Unix socket, it answers each connection's
// one request with the next of its scripted answers (Connection: close), and keeps what it was
// asked. Each wait on the client is bounded, so a test that goes wrong fails instead of hanging.
#ifndef AUTH_TEST_HTTP_FAKE_H
#define AUTH_TEST_HTTP_FAKE_H

#include <ammon_test.h>
#include <stdio.h>
#include <string.h>

#include <platform.h>

#include "../src/auth_internal.h"

enum : uint64_t { FAKE_WAIT_MS = 10'000 };
enum { FAKE_MAX = 8 };

struct fake_asked {
    struct buf head; // the request line and headers, as sent
    struct buf body;
};

struct http_fake {
    bool unix_socket;
    struct platform_tcp_listener tcp;
    struct platform_unix_listener local;
    uint16_t port;
    struct buf path; // the socket's, for a Unix one
    struct buf url;  // http://127.0.0.1:<port>, for a TCP one
    const char *answers[FAKE_MAX]; // each whole: status line, headers and body
    size_t answer_count;
    struct fake_asked asked[FAKE_MAX];
    size_t asked_count; // read once the server has stopped
    struct platform_thread *thread;
};

// The value of a header in head, its name as curl writes it ("" when missing).
static inline str fake_header(const struct fake_asked *a, const char *name) {
    str head = buf_str(&a->head);
    size_t n = strlen(name);
    for (size_t at = 0; at < head.len;) {
        str rest = str_slice(head, at, head.len - at);
        size_t nl = str_find(rest, STR("\r\n"));
        str line = str_slice(rest, 0, nl);
        if (line.len > n && line.ptr[n] == ':' && str_eq(str_slice(line, 0, n), (str){name, n})) {
            return auth_trim_space(str_slice(line, n + 1, line.len - n - 1));
        }
        at += nl == rest.len ? rest.len : nl + 2;
    }
    return STR("");
}

// The request line: "POST /x HTTP/1.1".
static inline str fake_line(const struct fake_asked *a) {
    str head = buf_str(&a->head);
    return str_slice(head, 0, str_find(head, STR("\r\n")));
}

static inline void fake_serve_one(struct http_fake *f, struct platform_stream s) {
    struct fake_asked *a = &f->asked[f->asked_count];
    buf_init(&a->head, alloc_heap());
    buf_init(&a->body, alloc_heap());
    struct buf got;
    buf_init(&got, alloc_heap());
    size_t end = 0;
    size_t want = SIZE_MAX;
    for (;;) {
        if (want == SIZE_MAX) {
            end = str_find(buf_str(&got), STR("\r\n\r\n"));
            if (end < got.len) {
                buf_put(&a->head, str_slice(buf_str(&got), 0, end));
                str length = fake_header(a, "Content-Length");
                size_t n = 0;
                for (size_t i = 0; i < length.len; i++) {
                    n = n * 10 + (size_t)(length.ptr[i] - '0'); // house: counter
                }
                want = end + 4 + n; // house: counter
            }
        }
        if (want != SIZE_MAX && got.len >= want) {
            break;
        }
        char chunk[4096];
        size_t n = 0;
        enum platform_stream_failure why;
        struct error err;
        if (platform_stream_read_within(s, chunk, sizeof chunk, FAKE_WAIT_MS, &n, &why, &err) != status_ok || n == 0) {
            break;
        }
        buf_put(&got, (str){chunk, n});
    }
    if (want != SIZE_MAX) {
        buf_put(&a->body, str_slice(buf_str(&got), end + 4, got.len - end - 4)); // house: counter
    }
    f->asked_count++;
    struct error err;
    size_t sent = 0;
    enum platform_stream_failure why;
    (void)platform_stream_write_within(s, str_from(f->answers[f->asked_count - 1]), FAKE_WAIT_MS, &sent, &why, &err);
    buf_drop(&got);
}

static inline void fake_run(void *arg) {
    struct http_fake *f = arg;
    while (f->asked_count < f->answer_count) {
        struct platform_stream s;
        struct error err;
        enum status st = f->unix_socket ? platform_unix_accept(&f->local, &s, &err)
                                        : platform_tcp_accept(&f->tcp, &s, &err);
        if (st != status_ok) {
            return;
        }
        fake_serve_one(f, s);
        platform_stream_shutdown(s);
        platform_stream_close(&s);
    }
}

// An answer: "HTTP/1.1 <status>", the type, the body.
static inline const char *fake_answer(struct buf *keep, const char *status, const char *body) {
    buf_init(keep, alloc_heap());
    buf_format(keep,
               "HTTP/1.1 %s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               status, strlen(body), body);
    buf_put_byte(keep, '\0');
    return keep->ptr;
}

// Starts the fake on a loopback port, or a Unix socket in the temporary folder when unix_socket.
static inline void fake_start(struct http_fake *f, bool unix_socket) {
    f->unix_socket = unix_socket;
    buf_init(&f->path, alloc_heap());
    buf_init(&f->url, alloc_heap());
    struct error err;
    if (unix_socket) {
        struct buf dir;
        buf_init(&dir, alloc_heap());
        platform_temp_dir(&dir);
        char name[64];
        (void)snprintf(name, sizeof name, "auth-%lld.sock", (long long)platform_unix_ns());
        platform_path_join(&f->path, buf_str(&dir), str_from(name));
        buf_drop(&dir);
        CHECK(platform_unix_listen(buf_str(&f->path), &f->local, &err) == status_ok);
    } else {
        bool in_use = false;
        CHECK(platform_tcp_listen(0, &f->tcp, &f->port, &in_use, &err) == status_ok);
        buf_format(&f->url, "http://127.0.0.1:%u", (unsigned)f->port);
    }
    CHECK(platform_thread_start(fake_run, f, 0, "http fake", &f->thread, &err) == status_ok);
}

// Stops it once the client is done; what it was asked stays to be read, then fake_drop.
static inline void fake_stop(struct http_fake *f) {
    if (f->unix_socket) {
        platform_unix_listener_stop(&f->local);
    } else {
        platform_tcp_listener_stop(&f->tcp);
    }
    platform_thread_join(f->thread);
    if (f->unix_socket) {
        platform_unix_listener_close(&f->local);
        struct error ignored;
        (void)platform_file_remove(buf_str(&f->path), &ignored);
    } else {
        platform_tcp_listener_close(&f->tcp);
    }
}

static inline void fake_drop(struct http_fake *f) {
    for (size_t i = 0; i < f->asked_count; i++) {
        buf_drop(&f->asked[i].head);
        buf_drop(&f->asked[i].body);
    }
    buf_drop(&f->path);
    buf_drop(&f->url);
}

#endif
