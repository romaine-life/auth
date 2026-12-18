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
