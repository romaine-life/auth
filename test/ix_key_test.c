// ix's own key (auth_ix_key.h): what would lose it, let it out, or leave a PC with two ixes that are current,
// or none. The chip is a stand-in, and each ix has a copy of the save, as one process can't lend itself one.
#include <stdio.h>
#include <string.h>

#include <auth_ix_key.h>
#include <platform.h>
#include <save/kit.h>
#include <test_harness.h>

#include "ix_key_save/save.h"

#define KEY_SAVE "out/ix-key-one.save"
#define KEY_COPY "out/ix-key-two.save"

static uint8_t key_last_secret[32]; // what the chip was given last

// A chip whose key is its name's first letter.
STATUS static enum status key_lock(str name, str secret, struct buf *out, struct error *err) {
    (void)err;
    memcpy(key_last_secret, secret.ptr, sizeof key_last_secret);
    buf_put_byte(out, name.ptr[0]);
    for (size_t i = 0; i < secret.len; i++) {
        buf_put_byte(out, (char)(secret.ptr[i] ^ name.ptr[0]));
    }
    return status_ok;
}

STATUS static enum status key_unlock(str name, str locked, uint8_t *secret, size_t *len, struct error *err) {
    if (locked.len != 33 || locked.ptr[0] != name.ptr[0]) {
        error_set(err, "another chip's");
        return status_failed;
    }
    for (size_t i = 1; i < locked.len; i++) {
        secret[i - 1] = (uint8_t)(locked.ptr[i] ^ name.ptr[0]);
    }
    *len = locked.len - 1;
    return status_ok;
}

static const struct auth_ix_key_chip key_chip = {.lock = key_lock, .unlock = key_unlock};

static struct auth_ix_key *key_of(const char *save, const char *chip, const char *version) {
    return auth_ix_key_new(&(struct auth_ix_key_of){
        .save = str_from(save), .chip_key = str_from(chip), .pc = STR("pc"), .version = str_from(version), .chip = &key_chip});
}

static void key_copy(void) {
    struct error err;
    struct buf bytes;
    buf_init(&bytes, alloc_heap());
    CHECK(platform_file_read(STR(KEY_SAVE), &bytes, &err) == status_ok);
    CHECK(str_find(buf_str(&bytes), (str){(const char *)key_last_secret, sizeof key_last_secret}) == bytes.len);
    CHECK(platform_file_replace(STR(KEY_COPY), buf_str(&bytes), &err) == status_ok);
    buf_drop(&bytes);
}

static uint64_t key_generation(struct auth_ix_key *k, struct buf *public_key) {
    buf_clear(public_key);
    return auth_ix_key_generation(k, public_key);
}

TEST(a_key_is_signed_for_once_and_comes_back) {
    struct error err = {};
    (void)platform_dir_create_all(STR("out"), &err);
    (void)platform_file_remove(STR(KEY_SAVE), &err);
    struct buf first, second, born, statement;
    buf_init(&first, alloc_heap());
    buf_init(&second, alloc_heap());
    buf_init(&born, alloc_heap());
    buf_init(&statement, alloc_heap());
    bool founded = false;
    bool saved = false;
    struct auth_ix_key *old = key_of(KEY_SAVE, "ours", "v1");
    CHECK(auth_ix_key_start(old, &founded, &err) == status_ok && founded);
    CHECK(key_generation(old, &first) == 1);
    auth_ix_key_free(old);
    key_copy();
    old = key_of(KEY_SAVE, "ours", "v1");
    CHECK(auth_ix_key_start(old, &founded, &err) == status_ok && !founded);
    CHECK(key_generation(old, &second) == 1 && str_eq(buf_str(&first), buf_str(&second)));

    // Until it is signed for, the new one is nobody, and the old one's key is what the save gives back.
    struct auth_ix_key *next = key_of(KEY_COPY, "ours", "v2");
    CHECK(auth_ix_key_born(next, &born, &err) == status_ok);
    CHECK(key_generation(next, &second) == 0);
    auth_ix_key_free(next);
    next = key_of(KEY_COPY, "ours", "v2");
    CHECK(auth_ix_key_start(next, &founded, &err) == status_ok && !founded);
    CHECK(key_generation(next, &second) == 1 && str_eq(buf_str(&first), buf_str(&second)));
    auth_ix_key_free(next);

    // Signed for: it is the next, after a crash too; the old one is none, and signs for no other.
    next = key_of(KEY_COPY, "ours", "v2");
    buf_clear(&born);
    CHECK(auth_ix_key_born(next, &born, &err) == status_ok);
    CHECK(auth_ix_key_sign(old, buf_str(&born), STR("v2"), &statement, &err) == status_ok);
    CHECK(key_generation(old, &second) == 0);
    struct buf again;
    buf_init(&again, alloc_heap());
    CHECK(auth_ix_key_sign(old, buf_str(&born), STR("v2"), &again, &err) == status_failed);
    buf_drop(&again);
    statement.ptr[statement.len - 4] ^= 1;
    CHECK(auth_ix_key_take(next, buf_str(&statement), &saved, &err) == status_failed);
    CHECK(key_generation(next, &second) == 0);
    statement.ptr[statement.len - 4] ^= 1;
    CHECK(auth_ix_key_take(next, buf_str(&statement), &saved, &err) == status_ok && saved);
    CHECK(key_generation(next, &second) == 2 && str_eq(buf_str(&born), buf_str(&second)));
    auth_ix_key_free(next);
    next = key_of(KEY_COPY, "ours", "v2");
    CHECK(auth_ix_key_start(next, &founded, &err) == status_ok && !founded);
    CHECK(key_generation(next, &second) == 2 && str_eq(buf_str(&born), buf_str(&second)));
    auth_ix_key_free(next);

    // On another PC the same save opens no key, founds nothing, and is left as it is.
    next = key_of(KEY_COPY, "theirs", "v2");
    CHECK(auth_ix_key_start(next, &founded, &err) == status_failed && !founded);
    CHECK(key_generation(next, &second) == 0);
    auth_ix_key_free(next);
    next = key_of(KEY_COPY, "ours", "v2");
    CHECK(auth_ix_key_start(next, &founded, &err) == status_ok && key_generation(next, &second) == 2);
    auth_ix_key_free(next);
    auth_ix_key_free(old);
    buf_drop(&statement);
    buf_drop(&born);
    buf_drop(&second);
    buf_drop(&first);
}

// A later build must read this one's save, or a PC's ix loses its key at a release.
TEST(the_keys_save_is_read_by_later_builds) {
    struct auth_ix_key_save one = {.statement = STR("ix-key pc 1 v1 key 1 signature"), .locked = STR("locked"), .before = STR("ix-key pc 0 v0 key 0 signature\n"), .lineage = STR("4-abc"), .family = STR("ix-family 4-abc pc key signature")};
    const void *samples[] = {&one};
    struct save_kit kit = {&auth_ix_key_save_desc, auth_ix_key_save_declaration, samples, 1, .kept = "test/ix_key"};
    struct error err = {};
    if (save_kit_check(&kit, &err) != status_ok) {
        FAIL("%.*s", (int)error_text(&err).len, error_text(&err).ptr);
    }
}

// ---- two PCs' ixes over their link, on loopback

struct pair {
    struct auth_ix_key *key;
    struct authclient_link *link;
};

static struct pair pair_of(const char *save, const char *known, const char *pc, bool founds) {
    struct error err = {};
    struct pair p = {.key = auth_ix_key_new(&(struct auth_ix_key_of){.save = str_from(save),
                                                                     .known = str_from(known),
                                                                     .chip_key = STR("ours"),
                                                                     .pc = str_from(pc),
                                                                     .chip = &key_chip})};
    bool founded = false;
    if (founds && auth_ix_key_start(p.key, &founded, &err) != status_ok) {
        fault("%s", err.text);
    }
    struct authclient_link_config c = {.self = str_from(pc), .hub = STR("hub"), .again_ms = 20};
    auth_ix_key_who(p.key, &c.who);
    p.link = authclient_link_new(&c);
    return p;
}

static void pair_end(struct pair p) {
    authclient_link_free(p.link);
    auth_ix_key_free(p.key);
}

struct pair_door {
    struct platform_tcp_listener listener;
    struct authclient_link *hub;
};

// The hub's port: one connection at a time, its GET read and answered as the queue's server does.
static void pair_door_run(void *arg) {
    struct pair_door *d = arg;
    struct platform_stream s;
    struct error err = {};
    while (platform_tcp_accept(&d->listener, &s, &err) == status_ok) {
        char head[256];
        size_t n = 0;
        size_t got = 1;
        while (got == 1 && n < sizeof head && (n < 4 || memcmp(&head[n - 4], "\r\n\r\n", 4) != 0) &&
               platform_stream_read(s, &head[n], 1, &got, &err) == status_ok) {
            n += got;
        }
        if (platform_stream_write_all(s, STR("HTTP/1.1 200 OK\r\n\r\n"), &err) == status_ok) {
            authclient_link_serve(d->hub, s);
        }
        platform_stream_close(&s);
    }
}

static bool pair_up(struct authclient_link *l, uint64_t ms) {
    const uint64_t until = platform_timer_ms() + ms;
    while (!authclient_link_up(l, STR("hub")) && platform_timer_ms() < until) {
        platform_retry_pause_ms(5);
    }
    return authclient_link_up(l, STR("hub"));
}

STATUS static enum status pair_echo(void *ctx, const struct authclient_link_asked *q, struct error *err) {
    (void)ctx;
    (void)err;
    (void)authclient_link_part(q, q->body);
    return status_ok;
}

// An ix made by the hub's is let in, and its calls answered; a stranger with that PC's name isn't.
TEST(a_stranger_to_the_hub_is_refused) {
    static const char *const files[] = {"out/hub.save", "out/hub-known.save", "out/one.save", "out/one-known.save",
                                        "out/other.save"};
    struct error err = {};
    (void)platform_dir_create_all(STR("out"), &err);
    for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) {
        (void)platform_file_remove(str_from(files[i]), &err);
    }
    struct pair hub = pair_of(files[0], files[1], "hub", true);
    struct pair_door door = {.hub = hub.link};
    uint16_t port = 0;
    bool in_use = false;
    struct platform_thread *t = nullptr;
    CHECK(platform_tcp_listen(0, &door.listener, &port, &in_use, &err) == status_ok);
    CHECK(platform_thread_start(pair_door_run, &door, 0, "door", &t, &err) == status_ok);
    authclient_link_open(hub.link);
    authclient_link_answer(hub.link, STR("echo"), pair_echo, nullptr);

    struct buf secret, body, answer;
    buf_init(&secret, alloc_heap());
    buf_init(&body, alloc_heap());
    buf_init(&answer, alloc_heap());
    struct pair one = pair_of(files[2], files[3], "one", false);
    CHECK(auth_ix_birth_start(hub.key, STR("one"), &secret, &err) == status_ok);
    if (authclient_link_be_born(one.link, STR("127.0.0.1"), port, buf_str(&secret), &err) != status_ok) {
        FAIL("%s", err.text);
    }
    CHECK(authclient_link_dial(one.link, STR("127.0.0.1"), port, &err) == status_ok);
    CHECK(pair_up(one.link, 10'000));
    for (int i = 0; i < 50'000; i++) {
        buf_format(&body, "line %d\n", i);
    }
    struct authclient_link_call call = {
        .pc = STR("hub"), .kind = STR("echo"), .body = buf_str(&body), .answer = &answer, .timeout_ms = 10'000};
    CHECK(authclient_link_ask(one.link, &call, &err) == status_ok);
    CHECK(str_eq(buf_str(&answer), buf_str(&body)));
    authclient_link_undial(one.link);
    pair_end(one);

    // It knows the hub, as that one did, and has a key of its own that the hub never signed for.
    struct pair other = pair_of(files[4], files[3], "one", true);
    CHECK(authclient_link_dial(other.link, STR("127.0.0.1"), port, &err) == status_ok);
    CHECK(!pair_up(other.link, 300));
    authclient_link_undial(other.link);
    pair_end(other);

    authclient_link_shut(hub.link);
    platform_tcp_listener_stop(&door.listener);
    platform_thread_join(t);
    platform_tcp_listener_close(&door.listener);
    pair_end(hub);
    buf_drop(&answer);
    buf_drop(&body);
    buf_drop(&secret);
}
