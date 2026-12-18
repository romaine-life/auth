// auth as a part of the world (ix.md 7): its save, its pause and resume, and both its ports handed from
// one process to another, to a build that refuses them and to one that serves at them with the same
// store. The new build is this program.
#include <stdio.h>
#include <string.h>

#include <platform/hand.h>
#include <platform/handover.h>
#include <save/kit.h>

#include "../src/auth_internal.h"
#include "auth_save/save.h"
#include "client_certs.h"

enum : uint64_t { WAIT_MS = 10'000 };

static int failed;

#define EXPECT(what)                                                                                                   \
    do {                                                                                                               \
        if (!(what)) {                                                                                                 \
            (void)fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #what);                                           \
            failed++;                                                                                                  \
        }                                                                                                              \
    } while (0)

static void said(const struct error *err) {
    (void)fprintf(stderr, "  %.*s\n", (int)error_text(err).len, error_text(err).ptr);
}

// ---- one auth: its folder, its save and what it told its host

struct told {
    struct platform_mutex lock;
    struct platform_cond changed;
    size_t up, ended;
};

static void told_one(struct told *t, size_t *count) {
    platform_mutex_lock(&t->lock);
    (*count)++;
    platform_cond_broadcast(&t->changed);
    platform_mutex_unlock(&t->lock);
}
static void told_up(void *ctx) {
    struct told *t = ctx;
    told_one(t, &t->up);
}
static void told_ended(void *ctx) {
    struct told *t = ctx;
    told_one(t, &t->ended);
}

// Waits, bounded, until *count is n.
static bool told_reach(struct told *t, const size_t *count, size_t n) {
    uint64_t until = platform_timer_ms() + WAIT_MS;
    platform_mutex_lock(&t->lock);
    while (*count < n && platform_timer_ms() < until) {
        (void)platform_cond_wait_ms(&t->changed, &t->lock, 100);
    }
    bool reached = *count == n;
    platform_mutex_unlock(&t->lock);
    return reached;
}

struct one {
    struct told told;
    struct buf dir, config, save;
    uint16_t ports[2]; // the main one and PC sign-in's
};

static void one_path(const struct one *o, const char *leaf, struct buf *out) {
    buf_init(out, alloc_heap());
    platform_path_join(out, buf_str(&o->dir), str_from(leaf));
}

// An auth's folder at dir, to serve at ports.
static void one_at(struct one *o, str dir, const uint16_t ports[static 2]) {
    *o = (struct one){.ports = {ports[0], ports[1]}};
    platform_mutex_init(&o->told.lock);
    platform_cond_init(&o->told.changed);
    buf_init(&o->dir, alloc_heap());
    buf_put(&o->dir, dir);
    one_path(o, "config.json", &o->config);
    one_path(o, "auth.save", &o->save);
}

// Its config, written once.
static void one_config(const struct one *o) {
    struct buf key, store, k, s, json;
    one_path(o, "signer.pem", &key);
    one_path(o, "store", &store);
    buf_init(&k, alloc_heap());
    buf_init(&s, alloc_heap());
    buf_init(&json, alloc_heap());
    auth_json_string(&k, buf_str(&key));
    auth_json_string(&s, buf_str(&store));
    buf_format(&json,
               "{\"issuer\":\"https://auth.example\",\"bind\":\"127.0.0.1\",\"port\":%u,\"pc_sign_in\":{\"port\":%u},"
               "\"signer_key\":%.*s,\"signer_key_generate\":true,\"store\":%.*s}",
               (unsigned)o->ports[0], (unsigned)o->ports[1], (int)k.len, k.ptr, (int)s.len, s.ptr);
    struct error err;
    EXPECT(platform_file_write(buf_str(&o->config), buf_str(&json), &err) == status_ok);
    buf_drop(&json);
    buf_drop(&s);
    buf_drop(&k);
    buf_drop(&store);
    buf_drop(&key);
}

static void one_drop(struct one *o) {
    buf_drop(&o->save);
    buf_drop(&o->config);
    buf_drop(&o->dir);
    platform_cond_finish(&o->told.changed);
    platform_mutex_finish(&o->told.lock);
}

STATUS static enum status one_start(struct one *o, struct auth_role **role, struct error *err) {
    const str args[] = {STR("--config"), buf_str(&o->config)};
    const struct auth_role_host host = {
        .ctx = &o->told, .up = told_up, .ended = told_ended, .save = buf_str(&o->save)};
    return auth_role_start_in(args, 2, &host, role, err);
}

static void one_stop(struct auth_role *role) {
    auth_role_stop(role);
    EXPECT(auth_role_wait(role) == 0);
    auth_role_free(role);
}

// A folder of this test's own, made empty.
static void fresh_folder(struct buf *dir, const char *name) {
    buf_init(dir, alloc_heap());
    struct buf temp;
    buf_init(&temp, alloc_heap());
    platform_temp_dir(&temp);
    char leaf[96];
    (void)snprintf(leaf, sizeof leaf, "auth-part-%s-%u", name, (unsigned)platform_process_id());
    platform_path_join(dir, buf_str(&temp), str_from(leaf));
    buf_drop(&temp);
    struct error err;
    if (platform_is_dir(buf_str(dir))) {
        EXPECT(platform_dir_remove_all(buf_str(dir), &err) == status_ok);
    }
    EXPECT(platform_dir_create_all(buf_str(dir), &err) == status_ok);
}

// A port free a moment ago.
static uint16_t free_port(void) {
    struct platform_tcp_listener l;
    uint16_t port = 0;
    bool in_use = false;
    struct error err;
    EXPECT(platform_tcp_listen(0, &l, &port, &in_use, &err) == status_ok);
    platform_tcp_listener_close(&l);
    return port;
}

// ---- asking it

static void read_all(struct platform_stream *s, struct buf *got) {
    char chunk[2048];
    size_t n = 0;
    enum platform_stream_failure why;
    struct error err;
    while (platform_stream_read_within(*s, chunk, sizeof chunk, WAIT_MS, &n, &why, &err) == status_ok && n != 0) {
        buf_put(got, (str){chunk, n});
    }
    platform_stream_close(s);
}

// A request's first bytes sent to port, its end still to come.
static struct platform_stream asked(uint16_t port) {
    struct platform_stream s;
    struct error err;
    EXPECT(platform_tcp_connect(port, &s, &err) == status_ok);
    EXPECT(platform_stream_write_all(s, STR("GET /health HTTP/1.1\r\n"), &err) == status_ok);
    return s;
}

// The rest of it; whether it was answered as auth answers it at that port (in ix, a stranger's 404 at either).
static bool answered(struct platform_stream *s, const char *status) {
    struct error err;
    EXPECT(platform_stream_write_all(*s, STR("\r\n"), &err) == status_ok);
    struct buf got;
    buf_init(&got, alloc_heap());
    read_all(s, &got);
    bool ok = str_starts_with(buf_str(&got), str_from(status));
    if (!ok) {
        (void)fprintf(stderr, "  answered: %.*s\n", (int)got.len, got.ptr);
    }
    buf_drop(&got);
    return ok;
}

// Whether both ports answer: a stranger's 404, as ix's auth tells a stranger nothing (kb ix-takes-no-anonymous-calls).
static bool answers(const struct one *o) {
    struct platform_stream main = asked(o->ports[0]);
    struct platform_stream pc = asked(o->ports[1]);
    bool up = answered(&main, "HTTP/1.1 404 ");
    return answered(&pc, "HTTP/1.1 404 ") && up;
}

// The last two saves' bytes, as each message encodes.
static void saved_bytes(str path, struct buf *newest, struct buf *older) {
    struct save_file s;
    bool held = false;
    struct error err;
    enum save_got got = save_got_none;
    struct auth_save *msg = lang_new(alloc_heap(), &auth_save_desc);
    EXPECT(save_open_at(path, auth_save_declaration, &s, &held, &err) == status_ok);
    EXPECT(save_read(&s, alloc_heap(), &auth_save_desc, msg, &got, &err) == status_ok && got == save_got_newest);
    lang_encode(&auth_save_desc, msg, newest);
    lang_clear(alloc_heap(), &auth_save_desc, msg);
    bool found = false;
    EXPECT(save_read_older(&s, alloc_heap(), &auth_save_desc, msg, &found, &err) == status_ok && found);
    lang_encode(&auth_save_desc, msg, older);
    lang_free(alloc_heap(), &auth_save_desc, msg);
    save_close(&s);
}

// ---- the tests

// Every field, the same bytes after a save and a restore, and every earlier declaration's save.
static void the_save_keeps_everything(void) {
    struct auth_save_handle handles[] = {{.token = 0x1234'5678'9abc'def0, .kind = platform_handle_socket},
                                         {.token = 7, .kind = platform_handle_socket}};
    struct auth_listening main = {.port = 9420, .bind = STR("0.0.0.0"), .at = 9420, .listener = &handles[0]};
    struct auth_listening pc = {.port = 9422, .bind = STR("0.0.0.0"), .at = 9422, .listener = &handles[1]};
    struct auth_listening gateway = {.port = 9444, .bind = STR("0.0.0.0"), .at = 9444, .listener = &handles[1]};
    struct auth_save one = {.main = &main, .pc = &pc};
    struct auth_save none = {.main = &main};
    struct auth_save all = {.main = &main, .pc = &pc, .gateway = &gateway};
    const void *samples[] = {&one, &none, &all};
    struct save_kit kit = {
        .desc = &auth_save_desc, .declaration = auth_save_declaration, .samples = samples, .sample_count = 3};
    struct error err = {};
    bool ok = save_kit_check(&kit, &err) == status_ok;
    EXPECT(ok);
    if (!ok) {
        said(&err);
    }
}

static void a_pause_finishes_what_is_in_hand_and_carries_on(void) {
    struct buf dir;
    fresh_folder(&dir, "pause");
    struct one o;
    one_at(&o, buf_str(&dir), (uint16_t[2]){free_port(), free_port()});
    one_config(&o);
    struct auth_role *role = nullptr;
    struct error err;
    if (one_start(&o, &role, &err) != status_ok) {
        EXPECT(!"auth starts");
        said(&err);
        return;
    }
    EXPECT(told_reach(&o.told, &o.told.up, 1));
    EXPECT(answers(&o));
    struct buf why;
    buf_init(&why, alloc_heap());
    EXPECT(auth_role_pause(role, &why));
    // Asked while it is paused: answered once it goes on, its store open again.
    struct platform_stream waiting = asked(o.ports[0]);
    auth_role_resume(role);
    EXPECT(answered(&waiting, "HTTP/1.1 404 "));
    EXPECT(answers(&o));
    EXPECT(o.told.ended == 0);
    one_stop(role);
    // Started again with nothing handed across, as after a crash: it listens again at its ports.
    EXPECT(one_start(&o, &role, &err) == status_ok);
    EXPECT(answers(&o));
    one_stop(role);
    buf_drop(&why);
    one_drop(&o);
    EXPECT(platform_dir_remove_all(buf_str(&dir), &err) == status_ok);
    buf_drop(&dir);
}

// ---- two processes

// The state: "refuse", or the ports (two bytes each), the folder's length (two) and path, then the table.
[[noreturn]] static void new_build(struct platform_file state, struct platform_file ack) {
    struct buf bytes;
    buf_init(&bytes, alloc_heap());
    uint16_t head[3] = {};
    if (!platform_handover_read_state(state, &bytes) || str_eq(buf_str(&bytes), STR("refuse")) ||
        bytes.len < sizeof head) {
        platform_handover_answer(ack, STR("refused"));
        platform_handover_end_self(1);
    }
    memcpy(head, bytes.ptr, sizeof head);
    str rest = str_slice(buf_str(&bytes), sizeof head, SIZE_MAX);
    static struct one o;
    one_at(&o, str_slice(rest, 0, head[2]), head);
    struct auth_role *role = nullptr;
    struct error err;
    if (save_handles_collect(str_slice(rest, head[2], SIZE_MAX), &err) != status_ok ||
        one_start(&o, &role, &err) != status_ok) {
        platform_handover_answer(ack, error_text(&err));
        platform_handover_end_self(1);
    }
    bool up = told_reach(&o.told, &o.told.up, 1) && save_handles_release() == 0;
    platform_handover_answer(ack, up ? STR("ok") : STR("not up, or a port wasn't taken"));
    // Until the old build ends it.
    platform_retry_pause_ms(60'000);
    platform_handover_end_self(0);
}

// The old build's side of one move with auth paused, as ix/move does it: whether the new build
// took over. On true it still runs, to be ended by the caller, and the saves are lent to it.
static bool move_to_new(const struct one *o, bool refuse, struct platform_new_build *child) {
    struct error err;
    struct save_handing handing;
    EXPECT(save_handing_start(WAIT_MS, &handing, &err) == status_ok);
    EXPECT(handing.os.len == 2);
    struct buf self, bytes, table, left;
    buf_init(&self, alloc_heap());
    buf_init(&bytes, alloc_heap());
    buf_init(&table, alloc_heap());
    buf_init(&left, alloc_heap());
    struct platform_file state, ack;
    EXPECT(platform_current_exe(&self, &err) == status_ok);
    EXPECT(platform_handover_spawn(buf_str(&self), 0, STR("new"), handing.os.kept, handing.os.kept_len, child, &state,
                                   &ack, &err) == status_ok);
    struct platform_process process = {child->pid, child->process != 0 ? (intptr_t)child->process : -1};
    save_handing_give(&handing, &process, &table, &left);
    EXPECT(left.len == 0);
    const uint16_t head[3] = {o->ports[0], o->ports[1], (uint16_t)o->dir.len};
    if (refuse) {
        buf_put(&bytes, STR("refuse"));
    } else {
        buf_put(&bytes, (str){(const char *)head, sizeof head});
        buf_put(&bytes, buf_str(&o->dir));
        buf_put(&bytes, buf_str(&table));
    }
    EXPECT(save_lend_all() == 1);
    EXPECT(platform_handover_send_state(state, buf_str(&bytes), &err) == status_ok);
    struct platform_ack answer = platform_handover_wait_ack(ack, PLATFORM_HANDOVER_ACK_TIMEOUT_MS);
    bool took = answer.kind == platform_ack_ok;
    if (!took && !refuse) {
        (void)fprintf(stderr, "  the new build said: %.*s\n", (int)answer.line.len, answer.line.ptr);
    }
    platform_ack_drop(&answer);
    platform_file_close(&state);
    if (took) {
        save_handing_done(&handing);
    }
    save_handing_end(&handing);
    buf_drop(&left);
    buf_drop(&table);
    buf_drop(&bytes);
    buf_drop(&self);
    return took;
}

// The new build ended and the saves taken back, once it has let go of them.
static void new_build_ended(struct platform_new_build *child) {
    platform_new_build_kill(child);
    platform_new_build_close(child);
    struct error err;
    uint64_t until = platform_timer_ms() + WAIT_MS;
    bool back = save_lend_back(&err) == status_ok;
    while (!back && platform_timer_ms() < until) {
        platform_retry_pause_ms(50);
        back = save_lend_back(&err) == status_ok;
    }
    EXPECT(back);
}

static void the_ports_go_to_the_next_build_and_come_back_when_refused(void) {
    struct buf dir;
    fresh_folder(&dir, "move");
    struct one o;
    one_at(&o, buf_str(&dir), (uint16_t[2]){free_port(), free_port()});
    one_config(&o);
    struct auth_role *role = nullptr;
    struct error err;
    if (one_start(&o, &role, &err) != status_ok) {
        EXPECT(!"auth starts");
        said(&err);
        return;
    }
    struct buf why;
    buf_init(&why, alloc_heap());
    struct platform_new_build child;
    // Refused: the old build carries on, its save its own again.
    EXPECT(auth_role_pause(role, &why));
    EXPECT(!move_to_new(&o, true, &child));
    new_build_ended(&child);
    auth_role_resume(role);
    EXPECT(answers(&o));
    // Taken: the new build serves at the ports, the old one's paused still.
    EXPECT(auth_role_pause(role, &why));
    EXPECT(move_to_new(&o, false, &child));
    EXPECT(answers(&o));
    EXPECT(answers(&o));
    // Had the move then failed (another part wasn't up), the old build has it all back.
    new_build_ended(&child);
    auth_role_resume(role);
    EXPECT(answers(&o));
    one_stop(role);
    // The save the new build wrote once it had restored is the one it restored, byte for byte.
    struct buf restored, saved;
    buf_init(&restored, alloc_heap());
    buf_init(&saved, alloc_heap());
    saved_bytes(buf_str(&o.save), &restored, &saved);
    EXPECT(saved.len > 0 && str_eq(buf_str(&restored), buf_str(&saved)));
    buf_drop(&saved);
    buf_drop(&restored);
    buf_drop(&why);
    one_drop(&o);
    EXPECT(platform_dir_remove_all(buf_str(&dir), &err) == status_ok);
    buf_drop(&dir);
}

// ---- the home cluster gateway's port

static bool says(uint16_t port, const char *request, const char *status);

// A home token key (P-256, its secret and curve alone, as converge makes one), the tests' alone.
static const char home_key[] = "-----BEGIN EC PRIVATE KEY-----\n"
                               "MDECAQEEIAjrqz1giZxa9mxnuY9AGLwSlQ5e/Yi3vs+axSufRZEloAoGCCqGSM49\n"
                               "AwEH\n"
                               "-----END EC PRIVATE KEY-----\n";

// An auth's config at o's folder with the home token key and the gateway's port, whose CA is ca ("" for none yet).
static void one_gateway_config(const struct one *o, const char *ca) {
    struct buf key, store, home, gate, k, s, h, g, c, json;
    one_path(o, "signer.pem", &key);
    one_path(o, "store", &store);
    one_path(o, "home_token.pem", &home);
    one_path(o, "gateway.pem", &gate);
    buf_init(&k, alloc_heap());
    buf_init(&s, alloc_heap());
    buf_init(&h, alloc_heap());
    buf_init(&g, alloc_heap());
    buf_init(&c, alloc_heap());
    buf_init(&json, alloc_heap());
    auth_json_string(&k, buf_str(&key));
    auth_json_string(&s, buf_str(&store));
    auth_json_string(&h, buf_str(&home));
    auth_json_string(&g, buf_str(&gate));
    auth_json_string(&c, str_from(ca));
    buf_format(&json,
               "{\"issuer\":\"https://auth.example\",\"bind\":\"127.0.0.1\",\"port\":%u,\"signer_key\":%.*s,"
               "\"signer_key_generate\":true,\"store\":%.*s,\"home_token_key\":%.*s,"
               "\"home_token_issuer\":\"https://ix.home.example/home\",\"gateway\":{\"port\":%u,\"key\":%.*s,"
               "\"name\":\"auth.ix.internal\",\"client\":\"front-door\",\"client_ca\":%.*s}}",
               (unsigned)o->ports[0], (int)k.len, k.ptr, (int)s.len, s.ptr, (int)h.len, h.ptr, (unsigned)o->ports[1],
               (int)g.len, g.ptr, (int)c.len, c.ptr);
    struct error err;
    EXPECT(platform_file_write(buf_str(&home), str_from(home_key), &err) == status_ok);
    EXPECT(platform_file_write(buf_str(&o->config), buf_str(&json), &err) == status_ok);
    buf_drop(&json);
    buf_drop(&c);
    buf_drop(&g);
    buf_drop(&h);
    buf_drop(&s);
    buf_drop(&k);
    buf_drop(&gate);
    buf_drop(&home);
    buf_drop(&store);
    buf_drop(&key);
}

// What o's gateway port answers GET path with, into got, to a client with cert and key (nullptr: none) that pins the
// certificate auth keeps beside its key; nothing when the handshake ends it.
static void gateway_get(const struct one *o, const char *cert, const char *key, const char *path, struct buf *got) {
    struct error err = {};
    struct buf pin_path, pin, request;
    one_path(o, "gateway.crt", &pin_path);
    buf_init(&pin, alloc_heap());
    buf_init(&request, alloc_heap());
    buf_format(&request, "GET %s HTTP/1.1\r\nHost: ix.home.example\r\n\r\n", path);
    EXPECT(platform_file_read(buf_str(&pin_path), &pin, &err) == status_ok);
    struct netclient_tls_trust *trust = nullptr;
    struct platform_stream s;
    if (platform_tcp_connect(o->ports[1], &s, &err) == status_ok) {
        struct netclient_tls *tls = nullptr;
        enum netclient_tls_failure why;
        EXPECT(netclient_tls_trust_new(buf_str(&pin), &trust, &err) == status_ok);
        EXPECT(cert == nullptr ||
               netclient_tls_trust_identity(trust, str_from(cert), str_from(key), &err) == status_ok);
        if (netclient_tls_open(s, STR("auth.ix.internal"), trust, WAIT_MS, &tls, &why, &err) == status_ok &&
            netclient_tls_write(tls, buf_str(&request), WAIT_MS, &why, &err) == status_ok) {
            char chunk[2048];
            size_t n = 0;
            while (netclient_tls_read(tls, chunk, sizeof chunk, WAIT_MS, &n, &why, &err) == status_ok && n != 0) {
                buf_put(got, (str){chunk, n});
            }
        }
        netclient_tls_free(tls);
        platform_stream_close(&s);
        netclient_tls_trust_free(trust);
    }
    buf_drop(&request);
    buf_drop(&pin);
    buf_drop(&pin_path);
}

// Whether o's gateway port answers GET path with status (its first line's), to a client with cert and key.
static bool gateway_says(const struct one *o, const char *cert, const char *key, const char *path,
                         const char *status) {
    struct buf got;
    buf_init(&got, alloc_heap());
    gateway_get(o, cert, key, path, &got);
    bool ok = str_starts_with(buf_str(&got), str_from(status));
    buf_drop(&got);
    return ok;
}

// The home cluster's gateway, by its certificate, gets the home tokens' keys and their discovery document at the
// gateway's port, and nothing else there. No certificate, another CA's, an expired one, one for another name, or plain
// HTTP gets nothing at all. Its key is made once; with no CA for it yet, the port stays shut.
static void the_gateway_alone_gets_the_home_keys(void) {
    struct buf dir;
    fresh_folder(&dir, "gateway");
    struct one o;
    one_at(&o, buf_str(&dir), (uint16_t[2]){free_port(), free_port()});
    one_gateway_config(&o, "");
    struct auth_role *role = nullptr;
    struct error err;
    struct buf path, first, second, got;
    one_path(&o, "gateway.pem", &path);
    buf_init(&first, alloc_heap());
    buf_init(&second, alloc_heap());
    buf_init(&got, alloc_heap());
    if (one_start(&o, &role, &err) != status_ok) {
        EXPECT(!"auth starts with no CA for the gateway");
        said(&err);
    } else {
        EXPECT(!gateway_says(&o, test_cert_good, test_key_good, "/home/.well-known/keys", "HTTP/1.1 "));
        one_stop(role);
    }
    EXPECT(platform_file_read(buf_str(&path), &first, &err) == status_ok);
    one_gateway_config(&o, test_cert_ca);
    if (one_start(&o, &role, &err) != status_ok) {
        EXPECT(!"auth starts");
        said(&err);
    } else {
        gateway_get(&o, test_cert_good, test_key_good, "/home/.well-known/keys", &got);
        EXPECT(str_starts_with(buf_str(&got), STR("HTTP/1.1 200 ")));
        EXPECT(str_find(buf_str(&got), STR("\"keys\"")) < got.len && str_find(buf_str(&got), STR("ES256")) < got.len);
        EXPECT(gateway_says(&o, test_cert_good, test_key_good, "/home/.well-known/openid-configuration",
                            "HTTP/1.1 200 "));
        static const char *const elsewhere[] = {"/health", "/.well-known/jwks.json", "/api/ssh/ca",
                                                "/home/.well-known/keys/x", "/home", "/.well-known/keys"};
        for (size_t i = 0; i < sizeof elsewhere / sizeof elsewhere[0]; i++) {
            EXPECT(gateway_says(&o, test_cert_good, test_key_good, elsewhere[i], "HTTP/1.1 404 "));
        }
        EXPECT(!gateway_says(&o, nullptr, nullptr, "/home/.well-known/keys", "HTTP/1.1 "));
        EXPECT(!gateway_says(&o, test_cert_stranger, test_key_stranger, "/home/.well-known/keys", "HTTP/1.1 "));
        EXPECT(!gateway_says(&o, test_cert_expired, test_key_expired, "/home/.well-known/keys", "HTTP/1.1 "));
        EXPECT(!gateway_says(&o, test_cert_name, test_key_name, "/home/.well-known/keys", "HTTP/1.1 "));
        // Plain HTTP, as anything on the network could send.
        struct platform_stream plain;
        if (platform_tcp_connect(o.ports[1], &plain, &err) == status_ok) {
            (void)platform_stream_write_all(plain, STR("GET /home/.well-known/keys HTTP/1.1\r\n\r\n"), &err);
            buf_clear(&got);
            read_all(&plain, &got);
            EXPECT(!str_starts_with(buf_str(&got), STR("HTTP/1.1 ")));
        }
        // And the main port tells a stranger nothing of them, as before.
        EXPECT(says(o.ports[0], "GET /home/.well-known/keys HTTP/1.1\r\n", "HTTP/1.1 404 "));
        one_stop(role);
    }
    EXPECT(platform_file_read(buf_str(&path), &second, &err) == status_ok);
    EXPECT(first.len > 0 && str_eq(buf_str(&first), buf_str(&second)));
    buf_drop(&got);
    buf_drop(&second);
    buf_drop(&first);
    buf_drop(&path);
    one_drop(&o);
    EXPECT(platform_dir_remove_all(buf_str(&dir), &err) == status_ok);
    buf_drop(&dir);
}

// The status auth answers a request with at port, its first line's.
static bool says(uint16_t port, const char *request, const char *status) {
    struct platform_stream s;
    struct error err;
    EXPECT(platform_tcp_connect(port, &s, &err) == status_ok);
    EXPECT(platform_stream_write_all(s, str_from(request), &err) == status_ok);
    return answered(&s, status);
}

// In ix, whoever hasn't proven who it is is told nothing, not even that auth is up: every page, document
// and number the cloud's has for a stranger isn't there, and what signs a PC in refuses one with no proof.
static void a_stranger_is_told_nothing(void) {
    static const char *const closed[] = {"/", "/health", "/metrics", "/ready", "/.well-known/openid-configuration",
                                         "/api/auth/.well-known/openid-configuration", "/.well-known/jwks.json",
                                         "/api/auth/jwks", "/api/ssh/ca", "/pc-sign-in", "/admin", "/cli",
                                         "/sign-in/microsoft", "/api/auth/callback/google", "/api/auth/error",
                                         "/api/auth/get-session", "/api/auth/token", "/api/auth/cli/user-login",
                                         "/api/auth/oauth2/authorize", "/api/cli/requester-guidance",
                                         "/break-glass/1", "/api/auth/device/token/x"};
    static const char *const calls[] = {"/api/auth/device/enroll", "/api/auth/device/token", "/api/auth/device/adopt",
                                        "/api/auth/user/adopt", "/api/auth/device/grants",
                                        "/api/admin/machines/grants", "/api/approvals/decide", "/api/approvals/give",
                                        "/api/azure-access/requests", "/api/break-glass/requests",
                                        "/api/agent-devices/requests"};
    struct buf dir;
    fresh_folder(&dir, "stranger");
    uint16_t ports[2] = {free_port(), free_port()};
    struct one o;
    one_at(&o, buf_str(&dir), ports);
    one_config(&o);
    struct auth_role *role = nullptr;
    struct error err;
    EXPECT(one_start(&o, &role, &err) == status_ok);
    char request[256];
    for (size_t i = 0; i < sizeof closed / sizeof closed[0]; i++) {
        (void)snprintf(request, sizeof request, "GET %s HTTP/1.1\r\n", closed[i]);
        EXPECT(says(ports[0], request, "HTTP/1.1 404 "));
    }
    for (size_t i = 0; i < sizeof calls / sizeof calls[0]; i++) {
        (void)snprintf(request, sizeof request, "POST %s HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}", calls[i]);
        EXPECT(says(ports[0], request, "HTTP/1.1 4"));
    }
    one_stop(role);
    one_drop(&o);
    EXPECT(platform_dir_remove_all(buf_str(&dir), &err) == status_ok);
    buf_drop(&dir);
}

int main(int argc, char **argv) {
    for (int i = 1; i + 1 < argc; i++) {
        if (str_eq(str_from(argv[i]), STR("--upgrade"))) {
            struct platform_file state, ack;
            if (!platform_handover_take_pipes(str_from(argv[i + 1]), &state, &ack)) {
                return 2;
            }
            new_build(state, ack);
        }
    }
    the_save_keeps_everything();
    a_pause_finishes_what_is_in_hand_and_carries_on();
    the_ports_go_to_the_next_build_and_come_back_when_refused();
    a_stranger_is_told_nothing();
    the_gateway_alone_gets_the_home_keys();
    return failed == 0 ? 0 : 1;
}
